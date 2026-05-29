# Operator Runbook

## Pre-flight

1. 确认 `config/mission.conf` 中的任务编号、对端无人机和 corridor 与任务平台一致。
2. 确认边缘 witness 已收到最新 CA checkpoint。
3. 执行 `uav_trustlink --config config/mission.conf --json` 做起飞前自检。
4. 保存输出日志，作为任务审计材料。

## Field Encounter

无人机相遇后，系统会交换证书、证据包和握手绑定消息。操作员只需要关注最终决策：

- `ALLOW`：允许建立加密遥测或协同控制通道。
- `DENY`：保持隔离，禁止共享任务数据。
- `WARN`：检查配置路径、OpenSSL provider 和 checkpoint 时间窗口。

## Incident Handling

证据包篡改、checkpoint 过期、witness 门限不足或证书撤销都应记录为安全事件。现场不应通过手工放行绕过结果；需要恢复时由 CA 发布新 checkpoint，并重新生成证据包。
