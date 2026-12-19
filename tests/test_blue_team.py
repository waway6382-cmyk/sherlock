import io
import json

from sherlock_project.blue_team import BlueTeamDetector, read_json_lines, run


def test_brute_force_rule():
    detector = BlueTeamDetector(brute_force_threshold=3, window_seconds=300)
    alerts = []
    for index in range(3):
        alerts.extend(
            detector.detect(
                {
                    "event_type": "failed_login",
                    "timestamp": f"2026-12-19T04:5{index}:00+00:00",
                    "user": "lab-user",
                    "source_ip": "203.0.113.10",
                }
            )
        )
    assert len(alerts) == 1
    assert alerts[0].rule_id == "BT-001"
    assert alerts[0].severity == "high"


def test_temp_process_rule():
    detector = BlueTeamDetector()
    alerts = detector.detect(
        {
            "event_type": "process_start",
            "timestamp": "2026-12-19T04:56:00+00:00",
            "process_path": "/tmp/lab-sample",
            "host": "lab-linux",
        }
    )
    assert [alert.rule_id for alert in alerts] == ["BT-002"]


def test_persistence_and_account_rules():
    detector = BlueTeamDetector()
    alerts = detector.detect(
        {
            "event_type": "persistence_created",
            "timestamp": "2026-12-19T04:56:00+00:00",
            "host": "lab-linux",
            "command": "synthetic persistence marker",
        }
    ) + detector.detect(
        {
            "event_type": "account_created",
            "timestamp": "2026-12-19T04:57:00+00:00",
            "host": "lab-linux",
            "user": "lab-new-user",
            "actor": "lab-admin",
        }
    )
    assert [alert.rule_id for alert in alerts] == ["BT-003", "BT-004"]


def test_run_ignores_malformed_lines_and_writes_jsonl():
    input_stream = io.StringIO(
        "\n"
        "not-json\n"
        '{"event_type":"cron_created","timestamp":"2026-12-19T04:56:00+00:00"}\n'
    )
    output_stream = io.StringIO()

    alert_count = run(input_stream, output_stream)

    assert alert_count == 1
    alert = json.loads(output_stream.getvalue())
    assert alert["rule_id"] == "BT-003"
    assert list(read_json_lines(io.StringIO('{"event_type":"cron_created"}\n'))) == [
        {"event_type": "cron_created"}
    ]
