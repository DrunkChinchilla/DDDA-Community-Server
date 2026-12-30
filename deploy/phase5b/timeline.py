#!/usr/bin/env python3
"""Read one private recorder session, oldest segment first."""
import json
import sys
from pathlib import Path


def timeline(path):
    pending = {}
    last = 0
    ended = False
    session = None
    for part in (Path(str(path) + ".previous"), path):
        if not part.exists() and part != path:
            continue
        with part.open(encoding="utf-8") as stream:
            for line in stream:
                row = json.loads(line)
                if session is None:
                    session = row["session"]
                if session != row["session"]:
                    raise ValueError("mixed sessions")
                if row["event_id"] != last + 1:
                    print("GAP in available events, check retention or drops")
                last = row["event_id"]
                actor, target = row["participant"], row.get("target", "")
                kind, reason = row["kind"], row.get("reason", "")
                pair = actor, target
                if kind == "session_end":
                    ended = True
                    print("END", row.get("stats"))
                    continue
                if kind == "packet_header_received" and "tususerarea" in row.get("packet", "").lower():
                    print(row["time_utc"], last, row["connection_id"], actor,
                          "frame", row["packet"], row.get("packet_sequence"), row.get("payload_length"))
                if kind not in {
                    "packet_receive_failed", "packet_send_failed", "credential_bound_game_identity", "native_read_header",
                    "native_write_header", "native_snapshot_sent", "native_snapshot_partial",
                    "native_snapshot_received", "community_write_result", "request_rejected",
                    "commit_complete", "commit_without_successful_response",
                    "area_write_failed", "write_response_send_complete", "connection_closed",
                    "unknown_target_empty_response", "area_read_complete",
                    "unknown_target_sender_view", "unknown_recipient_queued",
                }:
                    continue
                print(row["time_utc"], last, row["connection_id"], actor, target, kind, reason)
                if kind == "native_snapshot_sent" and actor and target and actor != target:
                    pending[pair] = (last, "no later write header")
                if kind == "native_write_header" and pair in pending:
                    pending[pair] = (pending[pair][0], "header seen, no new reference confirmed")
                if kind == "community_write_result" and reason == "references_added":
                    pending.pop(pair, None)
    if not ended:
        print("Session live or incomplete. Final drop count unavailable.")
    for pair, state in pending.items():
        print("OBSERVATION", *pair, "read event", *state, "(intent unknown)")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: timeline.py /path/to/community.jsonl")
    timeline(Path(sys.argv[1]))
