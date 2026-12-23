mod https_client;
mod worker;

use crate::config::Config;
use crate::dkim_signer::DkimSigner;
use crate::smtp_responses::{LOCAL_ERROR_451, TRANSPORT_BUSY_421};
use crate::smtp_server::{Envelope, SmtpHandler, Transaction};
use crate::tcp::{TcpConnect, TcpStreamTrait};
use crate::utils::AddressDomain;
use async_trait::async_trait;
use std::collections::BTreeMap;
use std::str::FromStr;
use std::time::Duration;
use tokio::sync::mpsc::OwnedPermit;
use tokio::task::JoinSet;
use tokio::time::timeout;
use worker::{WorkerMessage, WorkerPool};

pub const HEADER_MAIL_FROM: &str = "X-MAIL-FROM";
pub const HEADER_RCPT_TO: &str = "X-MAIL-TO";

pub struct TransportHandler<S: TcpConnect> {
    dkim_signer: Option<DkimSigner>,
    workers: WorkerPool<S>,
}

impl<S> TransportHandler<S>
where
    S: TcpStreamTrait + TcpConnect,
    S::ConnectionContext: Default,
{
    /// Creates a new [`TransportHandler`].
    pub async fn new(config: Config) -> Result<Self, crate::error::Error> {
        let dkim_signer = if config.is_ipv4_only() {
            log::info!("IPv4-only mode - not initializing a DKIM signer.");
            None
        } else {
            Some(DkimSigner::new(&config.mail_domain).await?)
        };

        let workers = WorkerPool::new(config)?;

        Ok(Self {
            dkim_signer,
            workers,
        })
    }

    /// Same as [`Self::new`], but lets you set worker queue size and pool capacity.
    /// Additionally, loads an insecure DKIM key.
    ///
    /// Only used for tests.
    #[cfg(test)]
    pub fn with_queue_size_and_pool_capacity(
        config: Config,
        queue_size: usize,
        pool_capacity: usize,
    ) -> Result<Self, crate::error::Error> {
        let dkim_signer = Some(DkimSigner::with_test_key(&config.mail_domain)?);
        let workers =
            WorkerPool::with_queue_size_and_pool_capacity(config, queue_size, pool_capacity)?;

        Ok(Self {
            dkim_signer,
            workers,
        })
    }
}

#[derive(Debug, Default)]
pub struct TransactionState {
    permits: BTreeMap<AddressDomain, OwnedPermit<WorkerMessage>>,
}

#[async_trait]
impl<S> SmtpHandler for TransportHandler<S>
where
    S: TcpStreamTrait + TcpConnect,
    S::ConnectionContext: Default,
{
    type State = TransactionState;

    fn handle_rcpt_to(
        &self,
        address: &str,
        transaction: &mut Transaction<Self::State>,
    ) -> Result<(), String> {
        let domain = AddressDomain::from_str(address).map_err(|e| e.smtp_response())?;

        if transaction.state.permits.contains_key(&domain) {
            // We already acquired a permit for this domain
            return Ok(());
        }

        log::trace!("Trying to acquire a permit for {domain} worker...",);
        if let Some(permit) = self.workers.get_permit(&domain) {
            transaction.state.permits.insert(domain, permit);
        }

        Ok(())
    }

    fn handle_data_start(&self, transaction: &Transaction<Self::State>) -> Result<(), String> {
        // We want to prevent needlessly sending data from postfix to filtermail,
        // so we fail here if we didn't get any permit.
        //
        // Examplary scenario:
        // Consider destinations A and B, where A is unavailable.
        // We are sending a message to a group of 1@A, 2@A, 1@B, 2@B.
        // After handle_rcpt_to on every recipient, we end up with a permit for domain B (A fails).
        // handle_data_start passes and mail data is transmitted to filtermail.
        // Delivery to B is performed; 1@B and 2@B receive message and a message to 1@A and 2@A
        // is deferred.
        // After some time the message is retried, now we only try to acquire permit for A,
        // but fail -> empty `transaction.state.permits`
        // handle_data_start fails and mail data is not sent to filtermail.
        // This greatly reduces RAM usage, as unavailable destination can cause large numbers of
        // deferred mails to be constantly retried.

        if transaction.state.permits.is_empty() {
            return Err(TRANSPORT_BUSY_421.to_string());
        }

        Ok(())
    }

    /// Handles the DATA command and returns LMTP responses as single string.
    ///
    /// Never returns an error, as LMTP response is composite.
    async fn handle_data_dot(
        &self,
        transaction: &mut Transaction<Self::State>,
    ) -> Result<String, String> {
        let mut domain_rcpts_map = BTreeMap::new();

        for rcpt in &transaction.envelope.rcpt_to {
            let domain = AddressDomain::from_str(rcpt)
                // Currently we cancel all transactions if any recipient address is invalid.
                .map_err(|e| e.lmtp_response(transaction.envelope.rcpt_to.len()))?;
            domain_rcpts_map
                .entry(domain)
                .or_insert_with(Vec::new)
                .push(rcpt.to_string());
        }

        let signed_data = match &self.dkim_signer {
            Some(dkim_signer) => dkim_signer
                .sign(transaction.envelope.data.clone())
                .await
                .map_err(|e| {
                    // we need LMTP response (separate for each recipient)
                    std::iter::repeat_n(e, transaction.envelope.rcpt_to.len())
                        .collect::<Vec<_>>()
                        .join("\r\n")
                })?,
            None => {
                log::trace!("IPv4-only mode: DKIM signing skipped.");
                transaction.envelope.data.clone()
            }
        };

        // one transaction per domain
        let mut transactions = JoinSet::new();
        let mut task_id_domain_map = BTreeMap::new();

        for (rcpt_domain, rcpts) in &domain_rcpts_map {
            let domain_envelope = Envelope {
                mail_from: transaction.envelope.mail_from.clone(),
                rcpt_to: rcpts.clone(),
                data: signed_data.clone(),
            };
            let receiver_task_id =
                if let Some(permit) = transaction.state.permits.remove(rcpt_domain) {
                    let (message, receiver) = WorkerMessage::new(domain_envelope);
                    permit.send(message);
                    transactions
                        .spawn(async move {
                            // This value must be lower than postfix lmtp timeout,
                            // which is by default 10 minutes.
                            timeout(Duration::from_mins(9), receiver)
                                .await
                                .unwrap_or_else(|_| Ok(Err("451 Timeout".to_string())))
                        })
                        .id()
                } else {
                    transactions
                        .spawn(async move { Ok(Err(TRANSPORT_BUSY_421.to_string())) })
                        .id()
                };
            task_id_domain_map.insert(receiver_task_id, rcpt_domain);
        }

        let mut rcpt_response_map = BTreeMap::new();
        while let Some(result) = transactions.join_next_with_id().await {
            let domain = match &result {
                Ok((id, _)) => task_id_domain_map.remove(id),
                Err(e) => task_id_domain_map.remove(&e.id()),
            };

            let smtp_response = match result {
                Ok((_, Ok(Ok(resp)))) | Ok((_, Ok(Err(resp)))) => resp,
                Ok((_, Err(_))) => {
                    log::error!(
                        "Delivery to {} failed due to a dead worker!",
                        domain.map(AsRef::as_ref).unwrap_or("<unknown>")
                    );
                    if let Some(domain) = domain {
                        self.workers.cleanup(domain);
                    }
                    LOCAL_ERROR_451.to_string()
                }
                Err(e) => {
                    log::error!(
                        "Failed to join task while delivering to {}: {e}",
                        domain.map(AsRef::as_ref).unwrap_or("<unknown>")
                    );
                    LOCAL_ERROR_451.to_string()
                }
            };

            if let Some(domain) = domain
                && let Some(rcpts) = domain_rcpts_map.get(domain)
            {
                for rcpt in rcpts {
                    rcpt_response_map.insert(rcpt, smtp_response.clone());
                }
            }
        }

        // compose lmtp response...
        let ordered_responses: Vec<String> = transaction
            .envelope
            .rcpt_to
            .iter()
            .map(|rcpt| {
                rcpt_response_map
                    .remove(rcpt)
                    .unwrap_or_else(|| LOCAL_ERROR_451.to_string())
            })
            .collect();

        Ok(ordered_responses.join("\r\n"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::smtp_server::{Envelope, MockHandler, run_smtp_server};
    use crate::tcp::rec_stream::RecTcpStream;
    use n0_dns_resolver::DnsResolver;
    use regex::Regex;
    use rstest::{fixture, rstest};
    use serial_test::serial;
    use std::sync::Arc;
    use std::time::Duration;
    use testresult::TestResult;
    use tokio::net::{TcpSocket, TcpStream};
    use tokio::sync::mpsc::Receiver;

    const FILTERMAIL_IP: &str = "127.0.0.1";
    const FILTERMAIL_PORT: u16 = 10083;
    const FILTERMAIL_ADDR: (&str, u16) = (FILTERMAIL_IP, FILTERMAIL_PORT);

    /// Spawns a mockup SMTP server that accepts anything on `localhost:10025`.
    ///
    /// Returns a receiver that receives records of SMTP conversations.
    fn spawn_mock_mta() -> TestResult<Receiver<String>> {
        let socket = TcpSocket::new_v4()?;
        socket.set_nodelay(true)?;
        socket.set_reuseport(true)?;
        socket.bind("127.0.0.1:10025".parse()?)?;
        let remote_listener = socket.listen(8)?;
        let (tx, rx) = tokio::sync::mpsc::channel(128);
        tokio::spawn(async move {
            while let Ok((stream, _)) = remote_listener.accept().await {
                let tx_clone = tx.clone();
                let rec_stream = RecTcpStream::new(stream, tx_clone, true);
                tokio::spawn(async move {
                    crate::smtp_server::handle_connection(
                        rec_stream,
                        Arc::new(MockHandler),
                        9999, // arbitrary
                        true,
                    )
                    .await
                    .unwrap();
                });
            }
        });
        Ok(rx)
    }

    /// Spawns filtermail-transport.
    ///
    /// Returns a pointer to the underlying handler.
    fn spawn_filtermail_transport(
        queue_size: usize,
        pool_capacity: usize,
    ) -> TestResult<Arc<TransportHandler<TcpStream>>> {
        let config = Config::default();
        let transport = Arc::new(TransportHandler::with_queue_size_and_pool_capacity(
            config.clone(),
            queue_size,
            pool_capacity,
        )?);
        tokio::spawn(run_smtp_server(
            &FILTERMAIL_ADDR,
            transport.clone(),
            config.max_message_size,
        ));
        Ok(transport)
    }

    /// Sends envelope over LMTP.
    ///
    /// Returns a recorded LMTP conversation.
    ///
    /// Does not fail on negative response.
    async fn lmtp_send(envelope: &Envelope) -> TestResult<String> {
        let (tx, mut rx) = tokio::sync::mpsc::channel(128);
        let client_config = crate::smtp_client::ClientConfig::<'_, RecTcpStream> {
            client_hostname: "postfix",
            tls_config: None,
            lmtp: true,
            connection_context: tx,
        };
        let _ = crate::smtp_client::send(
            FILTERMAIL_IP,
            FILTERMAIL_PORT,
            envelope,
            client_config,
            Arc::new(DnsResolver::system_with_fallback()),
            &mut None,
        )
        .await;

        let record = rx.recv().await.unwrap();

        Ok(record)
    }

    /// Redacts time-dependent `t`, `x`, and `b` values inside dkim signatures for insta snapshots.
    fn strip_dkim_signature_variables(snapshot: String) -> String {
        let t = Regex::new(r"t=[0-9]*; ").unwrap();
        let x = Regex::new(r"x=[0-9]*; ").unwrap();
        let b = Regex::new(r"b=[0-9a-zA-Z+/]*(\r\n>\s\s[0-9a-zA-Z+/=]*)*").unwrap();
        let snap = t.replace_all(&snapshot, "t=...; ").to_string();
        let snap = x.replace_all(&snap, "x=...; ").to_string();
        b.replace_all(&snap, "b=...").to_string()
    }

    #[fixture]
    fn addrs1() -> Vec<String> {
        let mut vec = Vec::new();
        for idx in 0..5 {
            vec.push(format!("{idx}@one.example.org"))
        }
        vec
    }

    #[fixture]
    fn addrs2() -> Vec<String> {
        let mut vec = Vec::new();
        for idx in 0..5 {
            vec.push(format!("{idx}@two.example.org"))
        }
        vec
    }

    #[rstest]
    #[tokio::test]
    async fn test_rcpt_to_and_start_data(addrs1: Vec<String>, addrs2: Vec<String>) -> TestResult {
        let transport_handler = TransportHandler::<TcpStream>::with_queue_size_and_pool_capacity(
            Config::default(),
            1,
            500,
        )?;
        let domain1 = AddressDomain::from_str(addrs1.first().unwrap())?;
        let domain2 = AddressDomain::from_str(addrs2.first().unwrap())?;

        {
            let mut trans_1 = Transaction::default();
            let mut trans_2 = Transaction::default();
            let mut trans_3 = Transaction::default();

            transport_handler.handle_rcpt_to(addrs1.first().unwrap(), &mut trans_1)?;
            assert!(trans_1.state.permits.contains_key(&domain1));

            // Within one transaction, we only use one worker permit, so queue_size=1 is enough.
            transport_handler.handle_rcpt_to(addrs1.get(1).unwrap(), &mut trans_1)?;
            assert!(trans_1.state.permits.contains_key(&domain1));

            // However, a second transaction with the same domain won't get a permit.
            transport_handler.handle_rcpt_to(addrs1.get(2).unwrap(), &mut trans_2)?;
            assert!(!trans_2.state.permits.contains_key(&domain1));

            // Different domain will work though, as it uses a separate worker, with its own queue.
            transport_handler.handle_rcpt_to(addrs2.first().unwrap(), &mut trans_2)?;
            assert!(trans_2.state.permits.contains_key(&domain2));

            // Third transaction won't get any permits.
            transport_handler.handle_rcpt_to(addrs1.get(3).unwrap(), &mut trans_3)?;
            transport_handler.handle_rcpt_to(addrs2.get(2).unwrap(), &mut trans_3)?;
            assert!(!trans_3.state.permits.contains_key(&domain1));
            assert!(!trans_3.state.permits.contains_key(&domain2));

            // all permits granted -> accept DATA command
            assert_eq!(transport_handler.handle_data_start(&trans_1), Ok(()));

            // some permits granted -> accept DATA command
            assert_eq!(transport_handler.handle_data_start(&trans_2), Ok(()));

            // no permits granted -> reject
            assert!(transport_handler.handle_data_start(&trans_3).is_err());
        }

        // Transactions (and owned by them permits) going out of scope frees the queues.
        let mut trans_4 = Transaction::default();
        transport_handler.handle_rcpt_to(addrs1.first().unwrap(), &mut trans_4)?;
        transport_handler.handle_rcpt_to(addrs2.first().unwrap(), &mut trans_4)?;
        assert!(trans_4.state.permits.contains_key(&domain1));
        assert!(trans_4.state.permits.contains_key(&domain2));

        Ok(())
    }

    #[rstest]
    #[serial]
    #[tokio::test]
    async fn test_smtp_send_mail() -> TestResult {
        let mut remote_mta = spawn_mock_mta()?;
        spawn_filtermail_transport(1, 2)?;

        let envelope = Envelope {
            mail_from: "sender@here".to_string(),
            rcpt_to: vec![
                // Taking advantage of the fact that localhost and [127.0.0.1] are recognized as
                // different destinations.
                "a1@localhost".to_string(),
                "a2@localhost".to_string(),
                "b1@[127.0.0.1]".to_string(),
                "b2@[127.0.0.1]".to_string(),
            ],
            data: "From: me <sender@here>\r\n\r\n.\r\nmessage\r\n".into(),
        };

        let record = lmtp_send(&envelope).await?;

        let mut remote_records = [
            strip_dkim_signature_variables(remote_mta.recv().await.unwrap()),
            strip_dkim_signature_variables(remote_mta.recv().await.unwrap()),
        ];
        remote_records.sort_by_key(|s| s.contains("b1@[127.0.0.1]"));
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(remote_mta.is_empty());

        insta::assert_snapshot!(format!(
            "[postfix -> filtermail-transport]\r\n{record}\r\n\
            [filtermail-transport -> destination A]\r\n{}\r\n\
            [filtermail-transport -> destination B]\r\n{}",
            remote_records[0], remote_records[1]
        ));

        Ok(())
    }

    #[rstest]
    #[serial]
    #[tokio::test]
    async fn test_smtp_send_mail_double_from() -> TestResult {
        let remote_mta = spawn_mock_mta()?;
        spawn_filtermail_transport(1, 2)?;

        let envelope = Envelope {
            mail_from: "sender@here".to_string(),
            rcpt_to: vec![
                "a1@localhost".to_string(),
                "a2@localhost".to_string(),
                "b1@[127.0.0.1]".to_string(),
                "b2@[127.0.0.1]".to_string(),
            ],
            data: "From: notme <someone@somewhere>\r\nFrom: me <sender@here>\r\n\r\nmessage\r\n"
                .into(),
        };

        let record = lmtp_send(&envelope).await?;
        tokio::time::sleep(Duration::from_secs(1)).await;
        // remote MTA never receives anything
        assert!(remote_mta.is_empty());

        insta::assert_snapshot!(format!("[postfix -> filtermail-transport]\r\n{record}\r\n"));

        Ok(())
    }

    #[rstest]
    #[serial]
    #[tokio::test]
    async fn test_smtp_send_mail_defer() -> TestResult {
        let mut remote_mta = spawn_mock_mta()?;
        let transport = spawn_filtermail_transport(1, 500)?;

        let mut envelope = Envelope {
            mail_from: "sender@here".to_string(),
            rcpt_to: vec!["a1@localhost".to_string(), "b1@[127.0.0.1]".to_string()],
            data: "From: me <sender@here>\r\n\r\nmessage\r\n".into(),
        };

        let (record_postfix_1, record_filtermail_1) = {
            // simulate full queue on [127.0.0.1] worker
            let _permit = transport
                .workers
                .get_permit(&AddressDomain::Literal("127.0.0.1".to_string()));

            let record_postfix = lmtp_send(&envelope).await?;

            let record_filtermail =
                strip_dkim_signature_variables(remote_mta.recv().await.unwrap());
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert!(remote_mta.is_empty());
            (record_postfix, record_filtermail)
        };

        // retry deferred
        envelope.rcpt_to.remove(0);
        let record_postfix_2 = lmtp_send(&envelope).await?;
        let record_filtermail_2 = strip_dkim_signature_variables(remote_mta.recv().await.unwrap());
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(remote_mta.is_empty());

        insta::assert_snapshot!(format!(
            "TRANSACTION 1\r\n\
            [postfix -> filtermail-transport]\r\n{record_postfix_1}\r\n\
            [filtermail-transport -> destination A]\r\n{record_filtermail_1}\r\n\r\n\
            TRANSACTION 2\r\n\
            [postfix -> filtermail-transport]\r\n{record_postfix_2}\r\n\
            [filtermail-transport -> destination B]\r\n{record_filtermail_2}",
        ));

        Ok(())
    }

    #[rstest]
    #[serial]
    #[tokio::test]
    async fn test_smtp_send_mail_worker_cap_exceeded() -> TestResult {
        let mut remote_mta = spawn_mock_mta()?;
        spawn_filtermail_transport(30, 1)?;

        let envelope_1 = Envelope {
            mail_from: "sender@here".to_string(),
            rcpt_to: vec!["a1@localhost".to_string()],
            data: "From: me <sender@here>\r\n\r\nmessage\r\n".into(),
        };

        let envelope_2 = Envelope {
            mail_from: "sender@here".to_string(),
            rcpt_to: vec!["b1@[127.0.0.1]".to_string()],
            data: "From: me <sender@here>\r\n\r\nmessage\r\n".into(),
        };

        // 1
        let (record_postfix_1, record_filtermail_1) = {
            let record_postfix = lmtp_send(&envelope_1).await?;
            let record_filtermail = remote_mta.recv().await.unwrap();
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert!(remote_mta.is_empty());
            (
                record_postfix,
                strip_dkim_signature_variables(record_filtermail),
            )
        };

        // 2
        let record_postfix_2 = lmtp_send(&envelope_2).await?;
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(remote_mta.is_empty());

        insta::assert_snapshot!(format!(
            "TRANSACTION 1\r\n\
            [postfix -> filtermail-transport]\r\n{record_postfix_1}\r\n\
            [filtermail-transport -> destination A]\r\n{record_filtermail_1}\r\n\r\n\
            TRANSACTION 2\r\n\
            [postfix -> filtermail-transport]\r\n{record_postfix_2}"
        ));

        Ok(())
    }
}
