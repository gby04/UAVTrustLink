# UAVTrustLink

UAVTrustLink 是一个面向无人机野外相遇场景的轻量身份互信应用。它使用 TinyPKI v1.0.0 作为底层 PKI 核心，在没有实时连接 CA 的情况下完成两架无人机之间的证书验证、状态证明验证和安全会话建立。

场景设定很直接：远端 CA 已经为无人机签发 ECQV 证书，边缘站点缓存 CA 发布的 checkpoint，并用 witness 签名确认当前发证和撤销状态。无人机在野外相遇时携带自己的证书和证据包，对方只需要本地保存的 CA 公钥、checkpoint 和 witness 策略，就能判断身份和状态是否可信。

## 场景链路

1. CA 为 Drone A 和 Drone B 签发 ECQV 证书。
2. Edge/Witness 对 CA 当前 checkpoint 签名。
3. Drone A 和 Drone B 交换握手绑定消息、证书和证据包。
4. 双方本地验证证书、撤销证明、发证证明和 witness 签名。
5. 验证通过后建立 SM2/SM4 保护的安全通信会话。
6. 被篡改的证据包会被拒绝。

## 运行结果

程序输出的关键事件如下：

```text
[OK] issue Drone A certificate
[OK] issue Drone B certificate
[OK] import signed checkpoint
[OK] verify Drone B evidence from Drone A
[OK] verify Drone A evidence from Drone B
[OK] establish matching secure session keys
[OK] encrypted telemetry recovered by peer
[OK] tampered evidence rejected
```

在运行环境未启用 SM4 AEAD provider 时，程序会保留证书、证据包和会话密钥协商验证，并明确输出运行时不支持 SM4 AEAD 的状态。

## 构建

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --target uav_trustlink -j 2
./build/uav_trustlink
```

本仓库固定使用 TinyPKI v1.0.0。
