# DH 密钥协商仿真系统

基于 PySide6 的 Diffie-Hellman 密钥交换可视化仿真系统，支持中间人攻击（MITM）演示。

## 功能

- 大素数生成（Miller-Rabin 素性测试）
- 本原根计算
- DH 密钥协商完整流程
- AES-256-CBC 对称加密通信
- 中间人攻击模拟（拦截/解密/篡改/伪造）
- 消息发送动画（v3）

## 运行

```bash
pip install pyside6 pyaes
cd v3
python main.py
```

## 版本

- `v2/` — 基础版本，三列面板布局
- `v3/` — 紧凑布局 + 消息发送动画（虚线箭头 + 信封飞行）