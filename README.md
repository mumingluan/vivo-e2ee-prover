# vivo E2EE Prover

调整 vivo VMS 的风险输入与信用评分返回值，并兼容云空间、查找网络过长的存储标识。

VMS 中处理的输入是调试标志、开发者选项、root adbd 和 Frida socket。授权调用方读取评分时返回 `3`，随后仍通过官方任务执行本地计算和云端同步。云空间和查找网络中超过 64 字符的十六进制存储标识会转为稳定的 MD5 摘要；已有短标识保持原格式。

## 使用

安装 APK，在 LSPosed 中启用，作用域选 `com.vivo.vms`、`com.bbk.cloud`、`com.vivo.e2ee` 和 `com.vivo.findphone`，然后重新启动相应宿主进程。模块没有桌面界面。

`com.vivo.e2ee` 作用域仅观察官方结果回调，不更改结果。查找网络复用原有标识提供函数，按缓存键、原格式处理和存储读取调用链识别，不绑定混淆类名。各宿主的私有 `files/vivo-e2ee-prover-status.json` 记录安装状态、评分或最后的数字错误码，内容变化时才写入。没有轮询，也不保存账号、设备标识、密钥、日志正文或请求内容。

返回分数不等于改变硬件可信状态，也不能保证服务器接受请求。存储标识变化可能被云端视为另一台备份设备。停用后，下次宿主启动会恢复原行为。

## 构建

Windows、Python 3、JDK 21、Android SDK platform 36、build-tools 36.1.0。设置 `JAVA_HOME` 和 `ANDROID_HOME`，运行 `python build.py`。Xposed API 82 会从官方仓库下载并核对摘要，只用于编译。

默认使用本机 Android debug keystore；私钥不随源码提供。使用自己的密钥构建，不能直接覆盖其他签名的 APK。

## 许可证

原有代码采用 GPL-3.0-only，Copyright (C) 2026 Axuan。第三方代码遵循各自许可证，见 [THIRD_PARTY.md](THIRD_PARTY.md)。

17.1.9.8 / Android 17 的 VMS 和云空间已通过生产识别器及改名、缺失、歧义回归检查。实机查找网络使用 119 字符标识时返回业务码 500，规范为 32 字符摘要后返回 0 并成功开启；服务器内部错误原因未确认。接口识别通过不能代表全部云端业务成功。

版本 `1.11`，包名 / 模块 ID：`com.axuan.vivoe2eeprover`。
