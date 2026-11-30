from tethergate.agent import MAX_OUTPUT_BYTES, Agent
from tethergate.protocol import MAX_LINE_BYTES, encode


def test_result_is_shrunk_to_fit_protocol_line():
    agent = Agent({"heartbeat_seconds": 5})
    sent = {}
    agent._send = lambda message: sent.update(message)  # type: ignore[method-assign]
    result = {
        "type": "result",
        "request_id": "r1",
        "allowed": True,
        "exit_code": 0,
        "stdout": "a" * MAX_OUTPUT_BYTES,
        "stderr": "b" * MAX_OUTPUT_BYTES,
        "duration_ms": 1,
        "timed_out": False,
        "truncated": False,
    }
    agent._send_result(result)
    assert len(encode(sent)) <= MAX_LINE_BYTES
    assert sent["truncated"] is True
    assert len(sent["stdout"]) < MAX_OUTPUT_BYTES
    assert len(sent["stderr"]) < MAX_OUTPUT_BYTES
