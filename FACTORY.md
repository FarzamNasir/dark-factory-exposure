# FACTORY

A three-seat software factory that runs in Band Desktop. One human message per stage
dispatches the work; after that the seats plan, build, review and verify on their own,
talking only in the Band room.

## Seats

| Seat | Owns | Never does | Harness | Model | Effort |
|---|---|---|---|---|---|
| Coordinator | Planning, splitting the spec into work items, self-contained handoffs, the requirement coverage list, decisions on ambiguity, stage reports | Write product code or tests | Claude Code | claude-sonnet-5-5 | medium |
| Implementer | Product code for one work item at a time, commits, handoffs with the revision hash | Accept its own work | Claude Code | claude-sonnet-5-5 | medium |
| Reviewer | The accept/reject gate: diff review against the full requirement text, running the official checker in isolated mode, independent black-box acceptance tests, browser checks, measuring the quality score against the documented baseline | Change product code | Claude Code | claude-sonnet-5-5 | medium |

The full instructions for each seat are in `mandates/`. They contain nothing specific to
any track: the spec arrives only in the dispatch message.

## How work flows

1. The human sends one dispatch to `@coordinator`: track, spec path for this stage only,
   result repository path, how to run the checker. Nothing else is sent until the stage report.
2. The coordinator reads the whole spec, writes a requirement coverage list and splits the
   work into small items. Each handoff to `@implementer` pastes the full requirement text it
   needs; no seat is ever told to "read the room".
3. The implementer builds one item, runs the build and the sample checks, commits, and hands
   off to `@reviewer` with the revision hash, what changed and which requirements it covers.
4. The reviewer checks out that exact revision, reviews the diff against the requirement text,
   runs the official checker itself, runs its own spec-derived acceptance tests, and answers
   with exactly one verdict: ACCEPT, or REJECT with the broken requirement, reproduction steps
   and evidence.
5. A rejection goes back to the implementer as a new work item. The coordinator never
   overrules a rejection without new evidence.
6. A stage is done when every requirement on the coverage list has an accepted item and the
   reviewer's isolated checker run claims the stage. The coordinator posts the stage report.
7. The next stage starts with a fresh dispatch: the coordinator copies the previous stage
   folder forward (without `.git`) and extends the copy. Earlier folders never change again.

## Design choices and what they cost

- **Three seats, not four.** We first ran four (a separate verifier writing acceptance tests).
  It worked well, but on a Claude Pro plan four seats ran out of the 5-hour usage window
  partway through a single stage. We folded the verifier's job into the reviewer's mandate.
  Cost: less parallelism during review. Gain: about a quarter less usage, and the whole run
  fits the plan.
- **All seats on Sonnet 5.5, medium effort.** Our practice runs started the coordinator and
  reviewer on Opus 5.5; Opus used about 60% of the tokens. Lesson: Band resumes an existing
  session with its original model, so a model change only applies in a fresh room.
- **The reviewer runs the official checker, not the implementer's word.** Acceptance always
  rests on a run the reviewer did itself, in the isolated mode used for judging.
- **Build to the spec, not to the tests.** The sample tests are a small part of the graded
  suite, so the reviewer writes its own tests from the requirement text and the coordinator
  tracks coverage per requirement, not per test.
- **Quality score is part of "done".** When the spec defines a measured score with a baseline,
  the coordinator plans work items to beat it and the reviewer measures it with the supplied
  simulator.
- **Self-contained handoffs.** Every handoff carries the full requirement text, so a seat
  never depends on scrolling the room.
- **Room etiquette.** Each seat acts only on messages that @mention it and never speaks for
  another seat (added after a seat answered a greeting meant for the coordinator).

## Environment

- Windows 11 with Band Desktop and Claude Code installed as Windows apps.
- Docker Desktop with the WSL 2 engine.
- The event checker (`python -m harness`) runs in WSL Ubuntu 24.04; seats call it with
  `wsl -d Ubuntu-24.04 -- bash -lc "..."`. The result repository lives on the Windows drive
  so both sides see it (`C:\hackathon\band-work\result` = `/mnt/c/hackathon/band-work/result`).
- Seats work in `C:\hackathon`, which holds only the kickoff checkout and the result repository.

## Standing it up

1. Install Band Desktop, Claude Code, Docker Desktop, Git and (in WSL) Python 3.12; sign in.
2. In Band Desktop create three agents named coordinator, implementer and reviewer:
   runtime Claude Code, this device, the model and effort above, working directory set to the
   folder that holds the kickoff checkout and the result repository, permission mode Auto, and
   each agent's file from `mandates/` linked under Instructions.
3. Create a room with the three agents and send one dispatch per stage to `@coordinator`
   naming the spec file, the result repository and the checker command.

## What we tried that failed

- Running Band Desktop inside WSL Ubuntu: the agent runtime check failed because Band's
  room tools did not register in Claude Code there. Moving Band and Claude Code to Windows
  fixed it.
- Four seats on Opus/Sonnet on a Pro plan: ran out of usage mid-stage (see above).
- In the final run nothing needed a person: no seat crashed, no stage was rerun, and every stage
  was accepted without a formal rejection (fixes found in probing went in as revisions).

## How the factory catches bad work

- Practice (toy track, stage 2): the reviewer rejected the first build because the page could
  show a stale counter when two clicks reached the server out of order. The implementer fixed
  it by serialising clicks; the reviewer accepted the second revision.
- Final run, stage 3: the reviewer's first probe found that the implementer's planner time
  budget could skip a bundle and leave slots unspent, which would break the spec's rule that a
  plan uses every slot that could still close an exposure. The implementer made the exhaustive
  search ignore the budget whenever slots remain and no bundle was found (commit 8e537f4); the
  reviewer re-ran the audit and accepted.
- Every stage was accepted only after the reviewer's own isolated-mode checker run claimed it,
  plus the reviewer's independent black-box tests (e.g. 51 browser checks of the dashboard at
  1280, 390 and 320 px from stage 2 on) and a simulator audit of every quarter it played.
- Final run, stage 4: the reviewer measured the slowest request at the largest data volume
  (0.586 s) and a hard crash (`kill -9`) with 180 days of history, which restarted in 5.8 s
  with no data lost, before accepting.

## Measured time and spend (final run)

| Stage | Dispatched | Reported done | Wall-clock | Claimed (isolated) | Rejections |
|---|---|---|---|---|---|
| 1 | Dec 18, 11:56 PM PKT | Dec 19, 12:23 AM | 27 min | yes | 0 |
| 2 | Dec 19, 1:10 PM | 1:40 PM | 30 min | yes | 0 |
| 3 | Dec 19, 2:32 PM | 3:49 PM | 77 min | yes | 0 (one risk found in probing, fixed in 8e537f4) |
| 4 | Dec 19, 8:48 PM | 10:30 PM | 102 min | yes, stages 1-4 | 0 (one revision, 0f843c3) |

Times are from `room.json` (PKT, UTC+5): the human dispatch and the coordinator's "Stage N accepted" message. Total build time across the four stages: 3 h 56 min. The room holds exactly four human messages, one dispatch per stage, plus the final "Stopped all agents". Planner score against the starting policy, as measured
by the reviewer with the supplied simulator (raw score, 0 = starting policy, 100 = no loss):

| Stage | Quarters measured | Scores |
|---|---|---|
| 1 | seeds 7, 1, 2 | 45.3, 37.9, 43.0 |
| 2 | seeds 1, 2, 3 | 64.8, 70.6, 70.7 |
| 3 | seed 1 on standard, shared, staggered | 57.8, 69.5, 72.2 |
| 4 | four 30-day quarters | 27.6, 28.4, 25.4, 27.1 |

Usage on a Claude Pro plan (share of one 5-hour window): stage 2 about 29%, stage 3 about 38%, stage 4 about 65%.

Token use per model is in `usage.json`: 3 sessions, all `claude-sonnet-5-5`; 980 uncached input,
2,095,583 cache-write, 83,214,310 cache-read and 423,660 output tokens. The run was paid for by a
Claude Pro subscription, not per token.

How `usage.json` was made: Band and Claude Code ran on Windows, so the session logs are at
`C:\Users\<user>\.claude\projects\C--hackathon\`. `harness usage` matches sessions with a
Linux-style path and found none there. We copied only the logs written after the final run began
(Dec 18, 18:50 UTC) into a scratch home and called the harness's own `usage.collect` on them with
`C:\hackathon` as the repo path, patching only `pathlib.PosixPath.absolute` so the Windows path is
kept as written. The counting code is the harness's, unchanged.
