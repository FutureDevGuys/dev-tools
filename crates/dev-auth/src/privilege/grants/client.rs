use super::model::{Envelope, FRAME_LIMIT, WIRE_SCHEMA};
use super::{ApprovalAgent, ApprovalOffer, ControlRequest, ControlResult, Failure};

/// Send one control request over an authenticated native connection. This never
/// obtains a password or retries an entered mutation after an uncertain reply.
/// A new administrator grant request accepts only its own terminal agent.
pub fn control(request: ControlRequest) -> ControlResult {
    control_with(request, ApprovalAgent::Terminal)
}

/// Like `control`, with the approval agents a new administrator grant request
/// accepts (ADR 0145). Other requests and workload launches ignore the choice.
pub fn control_with(request: ControlRequest, agent: ApprovalAgent) -> ControlResult {
    control_inner(request, None, None, agent)
}

/// Send one `run` request with the program's open descriptor beside it. The
/// coordinator digests and executes exactly that descriptor (ADR 0139).
pub fn run_program(request: ControlRequest, program: &std::fs::File) -> ControlResult {
    run_program_with(request, program, ApprovalAgent::Terminal)
}

/// Like `run_program`, with the approval agents the request accepts.
pub fn run_program_with(
    request: ControlRequest,
    program: &std::fs::File,
    agent: ApprovalAgent,
) -> ControlResult {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        control_inner(request, None, Some(program.as_raw_fd()), agent)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = program;
        control_inner(request, None, None, agent)
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn activate_bootstrap(
    grant: String,
    proof: &std::os::fd::OwnedFd,
    spawn: &std::os::fd::OwnedFd,
    release: &std::os::fd::OwnedFd,
) -> ControlResult {
    use std::os::fd::AsRawFd;
    control_inner(
        ControlRequest::ActivateLaunch {
            grant,
            bootstrap: true,
        },
        Some([proof.as_raw_fd(), spawn.as_raw_fd(), release.as_raw_fd()]),
        None,
        ApprovalAgent::Terminal,
    )
}

/// The frame to send, and the frame to send instead when this process has
/// started a terminal agent for the request (ADR 0145). Only a new
/// administrator grant request carries an approval offer. Every other
/// request, including a workload launch, sends the default offer, which the
/// wire omits, in both.
pub(super) fn frames(
    request: &ControlRequest,
    agent: ApprovalAgent,
) -> Result<(Vec<u8>, Vec<u8>), Failure> {
    let administrator = matches!(
        request,
        ControlRequest::Request { .. } | ControlRequest::Run { .. }
    );
    let encode = |terminal_agent: bool| match serde_json::to_vec(&Envelope {
        schema: WIRE_SCHEMA.to_owned(),
        request: request.clone(),
        approval: if administrator {
            ApprovalOffer::new(agent, terminal_agent)
        } else {
            ApprovalOffer::default()
        },
    }) {
        Ok(frame) if frame.len() <= FRAME_LIMIT => Ok(frame),
        _ => Err(Failure::InvalidRequest),
    };
    Ok((encode(false)?, encode(true)?))
}

fn control_inner(
    request: ControlRequest,
    launch: Option<[i32; 3]>,
    program: Option<i32>,
    agent: ApprovalAgent,
) -> ControlResult {
    let operation = request.operation();
    if let Err(failure) = request.validate() {
        return ControlResult::failure(operation, failure, Some(false));
    }
    if matches!(request, ControlRequest::Run { .. }) != program.is_some() {
        return ControlResult::failure(operation, Failure::InvalidRequest, Some(false));
    }
    let administrator = matches!(
        request,
        ControlRequest::Request { .. } | ControlRequest::Run { .. }
    );
    let Ok((frame, terminal_frame)) = frames(&request, agent) else {
        return ControlResult::failure(operation, Failure::InvalidRequest, Some(false));
    };
    #[cfg(target_os = "linux")]
    {
        let execution = request.execution_terminal();
        let approval = if administrator {
            super::transport::Approval::Administrator {
                with_terminal_agent: &terminal_frame,
            }
        } else if matches!(request, ControlRequest::LaunchRequest { .. }) {
            super::transport::Approval::Launch
        } else {
            super::transport::Approval::None
        };
        let deadline = if approval.is_requested() {
            330
        } else if matches!(
            request,
            ControlRequest::ActivateLaunch {
                bootstrap: true,
                ..
            }
        ) {
            35
        } else if execution.is_some() {
            10
        } else {
            // Revocation and `leave` wait for the stopped work (ADR 0141).
            super::STOP_SETTLE.as_secs() as u32 + 10
        };
        let endpoint = std::env::var_os("DEV_AUTH_GRANT_SOCKET")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| super::SYSTEM_SOCKET.into());
        if !endpoint.is_absolute() {
            return ControlResult::failure(operation, Failure::InvalidRequest, Some(false));
        }
        let response = if let Some(launch) = &launch {
            super::transport::exchange_with_launch_descriptors(
                &endpoint,
                &frame,
                execution,
                deadline,
                approval,
                Some(launch),
            )
        } else {
            super::transport::exchange(&endpoint, &frame, execution, deadline, approval, program)
        };
        match response {
            Ok(bytes) => match serde_json::from_slice::<ControlResult>(&bytes) {
                Ok(response)
                    if response.schema == super::RESULT_SCHEMA
                        && response.operation == operation =>
                {
                    response
                }
                _ => ControlResult::failure(
                    operation,
                    Failure::ProtocolViolation,
                    request.is_observation().then_some(false),
                ),
            },
            Err((failure, progress)) => ControlResult::failure(
                operation,
                failure,
                if request.is_observation() {
                    Some(false)
                } else {
                    progress
                },
            ),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (frame, terminal_frame, administrator, launch, program);
        ControlResult::failure(operation, Failure::NativeUnavailable, Some(false))
    }
}
