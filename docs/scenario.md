# UAVTrustLink Scenario

UAVTrustLink 关注的是移动设备之间的短时相遇。Drone A 和 Drone B 不依赖在线查询 CA，也不把边缘节点当作信任源。边缘节点只负责转交 checkpoint 和证据材料，最终验证在无人机本地完成。

系统中有三类角色：

- Remote CA：签发 ECQV 证书，发布撤销根、发证根和统一 checkpoint。
- Edge/Witness：缓存 CA 状态，对 checkpoint 做 witness 签名。
- UAV：携带证书和证据包，在相遇时完成本地验证并建立安全会话。

应用验证的安全条件包括：

- 证书必须由受信 CA 签发。
- 证据包必须绑定当前 checkpoint。
- 撤销证明必须证明证书未被撤销。
- 发证证明必须证明证书进入发证记录。
- witness 签名必须满足本地门限策略。
- 握手绑定消息必须覆盖双方临时公钥和会话转录本。
