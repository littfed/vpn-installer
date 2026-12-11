# Issue 05: Fleet Rollout and Live Verification

Status: resolved

## Description
Deploy `telemt` stack across fleet nodes (`Node-1`, `Node-2`, `Node-3`), update central registry `nodes.json` on `ru_master`, and verify live connectivity.

## Tasks
- [x] Standardize `Node-1` (`103.54.16.241`) with updated compose and files.
- [x] Deploy `telemt` on `Node-2` (`45.81.243.59`).
- [x] Deploy `telemt` on `Node-3` (`93.177.116.42`).
- [x] Update `nodes.json` on `ru_master` (`82.146.63.67`) with updated secrets and `wb.ru`.
- [x] Live canary socket probes and Telegram portal link verification.
