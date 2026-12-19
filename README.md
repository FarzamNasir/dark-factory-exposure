# Starfield x BAND: Dark Factory — exposure track

**Team:** Farzam Nasir (solo)
**Track:** exposure
**Stage reached:** 4 (all four stages claimed by the checker in isolated mode)

## How to read this repository

| Path | What it is |
|---|---|
| `FACTORY.md` | The factory: seats, how work flows, design choices, costs, failures and recovery |
| `mandates/` | One file per seat (coordinator, implementer, reviewer), each naming its harness and model |
| `room.json` | The full Band room session of the judged run, downloaded unchanged |
| `usage.json` | Tokens per model used by the seats |
| `stage-1/` … `stage-N/` | One complete service per stage, each with its own `Dockerfile`, `RUN.md` and source |

Every line under `stage-*/` was written by the seats in the Band room; the human sent one
dispatch message per stage and nothing else. To run a stage, follow its `RUN.md`.
