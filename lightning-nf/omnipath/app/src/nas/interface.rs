//! Per-state NAS message handling.
//!
//! A handler (in practice `UeContext`) implements [`NasMessageHandle<Req>`]
//! once **per NAS message type** it accepts, overriding only the
//! `state_transition_*` methods for the GMM states in which that message is
//! valid. Every other state falls through to a default that rejects the
//! message with [`InvalidStateTransition`].
//!
//! The request type is a trait *parameter* rather than an associated type so
//! that one handler can implement the trait for many message types, e.g.
//! `impl NasMessageHandle<NasRegistrationRequest> for UeContext` alongside
//! `impl NasMessageHandle<NasAuthenticationResponse> for UeContext`.

use std::{fmt::Debug, future::Future};

use bytes::Bytes;
use nas_models::{TlvDecode, TlvError};
use ngap_models::NgapPdu;
use thiserror::Error;

use crate::context::GmmState;

/// Result of a handled transition: the GMM state to move to and an optional
/// NGAP PDU (typically a DownlinkNasTransport) to send back to the gNB.
pub type TransitionResult<E> = Result<(GmmState, Option<NgapPdu>), E>;

/// A NAS message arrived in a GMM state that does not accept it.
#[derive(Error, Debug)]
#[error("Invalid state transition from {state} with request: {request:?}")]
pub struct InvalidStateTransition<R: Debug> {
	pub state: GmmState,
	pub request: R,
}

impl<R: Debug> InvalidStateTransition<R> {
	pub fn new(
		state: GmmState,
		request: R,
	) -> Self {
		Self { state, request }
	}
}

/// Rejects `req` in `state`; shared body of all default state handlers.
fn reject<Req, E>(
	state: GmmState,
	req: Req,
) -> impl Future<Output = TransitionResult<E>> + Send + Sync
where
	Req: Debug + Send + Sync,
	E: From<InvalidStateTransition<Req>>,
{
	async move { Err(InvalidStateTransition::new(state, req).into()) }
}

/// Handles NAS message `Req` according to the current GMM state.
///
/// Returned futures are `Send + Sync` so they can run inside the per-UE
/// `ContextQueue` (`PinnedSendSyncFuture`) and be `tokio::spawn`ed.
pub trait NasMessageHandle<Req>: Send + Sync
where
	Req: TlvDecode + Debug + Send + Sync + 'static,
{
	/// The handler's error type for this message.
	type Error: From<InvalidStateTransition<Req>> + From<TlvError> + Debug;

	/// Decodes the raw NAS message body into `Req`.
	fn decode(mut bytes: Bytes) -> Result<Req, TlvError> {
		Req::decode(bytes.len(), &mut bytes)
	}

	/// Optional hook run before dispatch. It may validate or adjust the
	/// request and override the state used for dispatch.
	fn pre_comp_state_change(
		&mut self,
		state: GmmState,
		_req: &mut Req,
	) -> Result<GmmState, Self::Error> {
		Ok(state)
	}

	/// Dispatches `req` to the handler for `from_state`.
	fn state_transition(
		&mut self,
		from_state: GmmState,
		req: Req,
	) -> impl Future<Output = TransitionResult<Self::Error>> + Send + Sync {
		async move {
			let mut req = req;
			let from_state = self.pre_comp_state_change(from_state, &mut req)?;
			match from_state {
				GmmState::Deregistered => self.state_transition_deregistered(req).await,
				GmmState::DeregistrationInitiated => {
					self.state_transition_deregistration_initiated(req).await
				}
				GmmState::RegistrationInitiated => {
					self.state_transition_registration_initiated(req).await
				}
				GmmState::Unauthenticated => self.state_transition_unauthenticated(req).await,
				GmmState::Authenticated => self.state_transition_authenticated(req).await,
				GmmState::SecurityModeDone => self.state_transition_security_mode_done(req).await,
				GmmState::Registered => self.state_transition_registered(req).await,
				GmmState::CommonProcedureInitiated => {
					self.state_transition_common_procedure_initiated(req).await
				}
				GmmState::Irrecoverable => self.state_transition_irrecoverable(req).await,
			}
		}
	}

	// --- Per-state handlers: default rejects the message ---

	fn state_transition_deregistered(
		&mut self,
		req: Req,
	) -> impl Future<Output = TransitionResult<Self::Error>> + Send + Sync {
		reject(GmmState::Deregistered, req)
	}

	fn state_transition_deregistration_initiated(
		&mut self,
		req: Req,
	) -> impl Future<Output = TransitionResult<Self::Error>> + Send + Sync {
		reject(GmmState::DeregistrationInitiated, req)
	}

	fn state_transition_registration_initiated(
		&mut self,
		req: Req,
	) -> impl Future<Output = TransitionResult<Self::Error>> + Send + Sync {
		reject(GmmState::RegistrationInitiated, req)
	}

	fn state_transition_unauthenticated(
		&mut self,
		req: Req,
	) -> impl Future<Output = TransitionResult<Self::Error>> + Send + Sync {
		reject(GmmState::Unauthenticated, req)
	}

	fn state_transition_authenticated(
		&mut self,
		req: Req,
	) -> impl Future<Output = TransitionResult<Self::Error>> + Send + Sync {
		reject(GmmState::Authenticated, req)
	}

	fn state_transition_security_mode_done(
		&mut self,
		req: Req,
	) -> impl Future<Output = TransitionResult<Self::Error>> + Send + Sync {
		reject(GmmState::SecurityModeDone, req)
	}

	fn state_transition_registered(
		&mut self,
		req: Req,
	) -> impl Future<Output = TransitionResult<Self::Error>> + Send + Sync {
		reject(GmmState::Registered, req)
	}

	fn state_transition_common_procedure_initiated(
		&mut self,
		req: Req,
	) -> impl Future<Output = TransitionResult<Self::Error>> + Send + Sync {
		reject(GmmState::CommonProcedureInitiated, req)
	}

	fn state_transition_irrecoverable(
		&mut self,
		req: Req,
	) -> impl Future<Output = TransitionResult<Self::Error>> + Send + Sync {
		reject(GmmState::Irrecoverable, req)
	}
}

#[cfg(test)]
mod tests {
	use std::future::Future;

	use bytes::Bytes;
	use nas_models::{TlvDecode, TlvError};
	use ngap_models::NgapPdu;

	use super::{GmmState, InvalidStateTransition, NasMessageHandle};

	#[derive(Debug)]
	struct ReqA;
	#[derive(Debug)]
	struct ReqB;

	impl TlvDecode for ReqA {
		fn decode(
			_len: usize,
			_bytes: &mut Bytes,
		) -> Result<Self, TlvError> {
			Ok(ReqA)
		}
	}
	impl TlvDecode for ReqB {
		fn decode(
			_len: usize,
			_bytes: &mut Bytes,
		) -> Result<Self, TlvError> {
			Ok(ReqB)
		}
	}

	#[derive(Debug, thiserror::Error)]
	enum ErrA {
		#[error(transparent)]
		InvalidState(#[from] InvalidStateTransition<ReqA>),
		#[error(transparent)]
		Tlv(#[from] TlvError),
	}

	#[derive(Debug, thiserror::Error)]
	enum ErrB {
		#[error(transparent)]
		InvalidState(#[from] InvalidStateTransition<ReqB>),
		#[error(transparent)]
		Tlv(#[from] TlvError),
	}

	/// Handles two different message types: the point of the generic trait.
	#[derive(Debug, Default)]
	struct Handler {
		calls: u32,
	}

	impl NasMessageHandle<ReqA> for Handler {
		type Error = ErrA;

		async fn state_transition_deregistered(
			&mut self,
			_req: ReqA,
		) -> Result<(GmmState, Option<NgapPdu>), ErrA> {
			self.calls += 1;
			Ok((GmmState::RegistrationInitiated, None))
		}
	}

	impl NasMessageHandle<ReqB> for Handler {
		type Error = ErrB;

		async fn state_transition_registered(
			&mut self,
			_req: ReqB,
		) -> Result<(GmmState, Option<NgapPdu>), ErrB> {
			self.calls += 1;
			Ok((GmmState::CommonProcedureInitiated, None))
		}
	}

	fn require_spawn_bounds<F>(_future: F)
	where
		F: Future + Send + Sync + 'static,
		F::Output: Send + 'static,
	{
	}

	#[tokio::test]
	async fn dispatches_each_message_type_to_its_own_impl() {
		let mut handler = Handler::default();

		let (state, pdu) = handler
			.state_transition(GmmState::Deregistered, ReqA)
			.await
			.unwrap();
		assert_eq!(state, GmmState::RegistrationInitiated);
		assert!(pdu.is_none());

		let (state, _) = handler
			.state_transition(GmmState::Registered, ReqB)
			.await
			.unwrap();
		assert_eq!(state, GmmState::CommonProcedureInitiated);
		assert_eq!(handler.calls, 2);
	}

	#[tokio::test]
	async fn unhandled_state_is_rejected_with_that_state() {
		let mut handler = Handler::default();

		let err = handler
			.state_transition(GmmState::Registered, ReqA)
			.await
			.unwrap_err();
		let ErrA::InvalidState(e) = err else {
			panic!("expected InvalidState, got {err:?}")
		};
		assert_eq!(e.state, GmmState::Registered);

		// Irrecoverable must report itself, not some other state.
		let err = handler
			.state_transition(GmmState::Irrecoverable, ReqB)
			.await
			.unwrap_err();
		let ErrB::InvalidState(e) = err else {
			panic!("expected InvalidState, got {err:?}")
		};
		assert_eq!(e.state, GmmState::Irrecoverable);
		assert_eq!(handler.calls, 0);
	}

	#[test]
	fn handler_future_satisfies_context_queue_bounds() {
		let handler = Handler::default();
		require_spawn_bounds(async move {
			let mut handler = handler;
			let _ = NasMessageHandle::<ReqA>::state_transition(
				&mut handler,
				GmmState::Deregistered,
				ReqA,
			)
			.await;
		});
	}
}
