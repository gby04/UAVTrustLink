# Security Model

UAVTrustLink 的核心信任前提是 CA 公钥、当前 checkpoint、witness 策略和本地任务配置。边缘站点可以缓存和转交证据，但不被当作最终信任源。

## Accepted Evidence

一次无人机相遇必须同时满足以下条件：

- ECQV 证书由可信 CA 签发。
- 证书未被当前撤销状态拒绝。
- 发证证明进入 CA 发布的发证记录。
- checkpoint 由 CA 签名并处于允许窗口。
- witness 签名满足任务配置中的门限策略。
- 握手绑定消息与当前任务、对端和 corridor 绑定。

## Rejection Cases

系统按失败闭锁处理以下情况：

- 证据包字段缺失或被篡改。
- checkpoint 过期或低于本地已见状态。
- witness 重复、门限不足或密钥版本不匹配。
- 对端证书已撤销。
- 任务配置与握手 transcript 不一致。

## Operational Notes

配置文件不应包含私钥。私钥和 CA 根材料应由上层平台或硬件安全模块管理。UAVTrustLink 负责验证和准入决策，不负责替代飞控系统的安全策略。
