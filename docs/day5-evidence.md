# Day 5 acceptance evidence

Owned repository: mehtaaditya/cehgate-demo. [Pull request 3](https://github.com/mehtaaditya/cehgate-demo/pull/3). Reports and inventory files were downloaded from GitHub Actions. The approver and requester are fixture roles for a solo demonstration. No independent human approval is claimed.

| Stage | UTC at scan start | Result | Blocking occurrences | Waiver | Workflow / attempt |
|---|---|---|---:|---|---|
| 1-blocked | 2026-12-10T11:28:58.927261+00:00 | FAIL | 1 | none | [Run 48535726638, attempt 1](https://github.com/mehtaaditya/cehgate-demo/actions/runs/48535726638/attempts/1) |
| 2-waived | 2026-12-10T11:31:12.807994+00:00 | PASS | 0 | active | [Run 48536091278, attempt 1](https://github.com/mehtaaditya/cehgate-demo/actions/runs/48536091278/attempts/1) |
| 3-expired | 2026-12-10T11:35:34.070343+00:00 | FAIL | 1 | expired | [Run 48536091278, attempt 2](https://github.com/mehtaaditya/cehgate-demo/actions/runs/48536091278/attempts/2) |
| 4-fixed | 2026-12-10T11:37:33.882400+00:00 | PASS | 0 | expired | [Run 48537180002, attempt 1](https://github.com/mehtaaditya/cehgate-demo/actions/runs/48537180002/attempts/1) |

The active and expired reports share PR head fd63c631fe6b3d048211798677822568a0dcd4f4. The ledger expired at 2026-12-10T11:34:51.956554+00:00. The rerun re-evaluated wall-clock time. The final fix removed the added call. The supplied release ledger is empty.

The demonstration recording imports these original PR reports into the newly installed dashboard. Its full service scan is executed live on the clean VM.
