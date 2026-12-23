use super::*;

#[derive(Clone, Copy)]
enum Stop {
    Session,
    Caller,
    TicketDeadline,
    SocketDeadline,
}

#[tokio::test(start_paused = true)]
async fn stalled_frame_yields_to_retirement_and_the_first_deadline() {
    for stop in [
        Stop::Session,
        Stop::Caller,
        Stop::TicketDeadline,
        Stop::SocketDeadline,
    ] {
        let (mut writer, mut reader) = tokio::io::duplex(1);
        let short = Duration::from_secs(1);
        let long = Duration::from_secs(60);
        let budget = (
            CancellationToken::new(),
            if matches!(stop, Stop::SocketDeadline) {
                short
            } else {
                long
            },
        );
        let caller = CancellationToken::new();
        let deadline = TokioInstant::now()
            + if matches!(stop, Stop::TicketDeadline) {
                short
            } else {
                long
            };
        let frame =
            encode_packet(super::super::OP_CALLBACKREQUEST, &1u32.to_le_bytes(), false).unwrap();
        let write = write_server_frame(
            &mut writer,
            &frame,
            Some(&budget),
            Some((deadline, &caller)),
        );
        tokio::pin!(write);
        tokio::select! {
            biased;
            _ = &mut write => panic!("the one-byte buffer must stall mid-frame"),
            () = std::future::ready(()) => {}
        }
        match stop {
            Stop::Session => budget.0.cancel(),
            Stop::Caller => caller.cancel(),
            Stop::TicketDeadline | Stop::SocketDeadline => tokio::time::advance(short).await,
        }
        let error = tokio::time::timeout(short, write)
            .await
            .expect("a stalled frame must release the session")
            .unwrap_err();
        assert_eq!(
            error.kind(),
            match stop {
                Stop::Session | Stop::Caller => io::ErrorKind::Interrupted,
                Stop::TicketDeadline | Stop::SocketDeadline => io::ErrorKind::TimedOut,
            }
        );
        assert_eq!(reader.read_u8().await.unwrap(), frame[0]);
    }
}
