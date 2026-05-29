# Run Result

The following result was produced with:

```bash
./build-product-mingw/uav_trustlink.exe --config config/mission.conf --json
```

Key events:

```text
[OK] load mission configuration
[INFO] mission=mission-corridor-7 local=DRONE-A peer=DRONE-B corridor=flight-corridor-7 edge=ridge-edge-witness-01
[OK] build edge-signed checkpoint
[OK] verify Drone B evidence from Drone A
[OK] verify Drone A evidence from Drone B
[OK] establish matching secure session keys
[OK] selected SM4-GCM secure channel
[OK] encrypted telemetry recovered by peer
[OK] tampered evidence rejected
```

Structured decision:

```json
{"product":"UAVTrustLink","mission":"mission-corridor-7","local":"DRONE-A","peer":"DRONE-B","decision":"ALLOW","fail_closed":true,"max_checkpoint_age_s":300}
```

The result shows the operational path expected in a field deployment: mission configuration is loaded first, the edge witness checkpoint is imported, both aircraft validate each other's evidence, a protected session is established, and tampered evidence is rejected before any trust decision is accepted.
