import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.workflow.workflow_events import EVENT_STEP_COMPLETED, EventBus, WorkflowEvent


def test_all_subscribers_receive_every_emitted_event_in_order():
    received = []
    bus = EventBus()
    bus.subscribe(lambda event: received.append(("first", event.type)))
    bus.subscribe(lambda event: received.append(("second", event.type)))

    bus.emit(WorkflowEvent(type=EVENT_STEP_COMPLETED, workflow_id="WF-1", step_id="recon"))

    assert received == [("first", EVENT_STEP_COMPLETED), ("second", EVENT_STEP_COMPLETED)]


def test_event_to_dict_carries_workflow_and_step_identity():
    event = WorkflowEvent(
        type=EVENT_STEP_COMPLETED,
        workflow_id="WF-1",
        step_id="recon",
        message="done",
        data={"step_name": "Recon"},
    )
    payload = event.to_dict()
    assert payload["workflow_id"] == "WF-1"
    assert payload["step_id"] == "recon"
    assert payload["data"]["step_name"] == "Recon"


def test_a_subscriber_that_raises_does_not_have_to_be_handled_by_the_bus():
    """The bus is deliberately a thin, synchronous fan-out - a broken subscriber (e.g. a
    future plugin) raising is the caller's problem, not silently swallowed."""
    bus = EventBus()
    bus.subscribe(lambda event: (_ for _ in ()).throw(RuntimeError("boom")))
    try:
        bus.emit(WorkflowEvent(type=EVENT_STEP_COMPLETED, workflow_id="WF-1"))
    except RuntimeError as error:
        assert str(error) == "boom"
    else:
        raise AssertionError("expected RuntimeError to propagate")
