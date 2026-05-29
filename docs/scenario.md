# UAVTrustLink Scenario

UAVTrustLink 关注移动设备之间的短时相遇。Drone A 和 Drone B 在没有实时 CA 连接的情况下完成本地验证，边缘节点负责转交 checkpoint 和证据材料，最终验证在无人机本地完成。

系统中有三类角色：

- Remote CA：签发 ECQV 证书，发布撤销根、发证根和统一 checkpoint。
- Edge/Witness：缓存 CA 状态，对 checkpoint 做 witness 签名。
- UAV：携带证书和证据包，在相遇时完成本地验证并建立安全会话。
- Flight Controller Adapter：接收 `ALLOW` 或 `DENY` 决策，控制遥测或协同任务通道。

应用验证的安全条件包括：

- 证书必须由受信 CA 签发。
- 证据包必须绑定当前 checkpoint。
- 撤销证明必须证明证书未被撤销。
- 发证证明必须证明证书进入发证记录。
- witness 签名必须满足本地门限策略。
- 握手绑定消息必须覆盖双方临时公钥和会话转录本。

生产部署时，任务系统负责生成 `mission.conf` 和 `fleet.csv`，UAVTrustLink 负责把 PKI 证据转化为准入结果。配置变更、checkpoint 更新和拒绝事件都应进入任务审计记录。
