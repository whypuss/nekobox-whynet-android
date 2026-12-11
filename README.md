# Nekobox WhyNet Android

基於 [whypuss/nekobox-mac](https://github.com/whypuss/nekobox-mac) 移植打造的 Android 原生四核心代理客戶端，完整整合自研 **WhyNet（TLS 1.3 + QUIC/UDP 同端口雙通道混合加速）** 協議與 **Liquid Glass 3.0 液態玻璃 / 懷舊雙風格 UI**。

## 下載安裝

前往 [GitHub Releases](https://github.com/whypuss/nekobox-whynet-android/releases/latest) 下載最新 APK：

- **Direct Download (`arm64-v8a`)**：[`Nekobox-WhyNet-Android-v1.7.0.apk`](https://github.com/whypuss/nekobox-whynet-android/releases/download/v1.7.0/Nekobox-WhyNet-Android-v1.7.0.apk)

## 核心特性

- **自研 WhyNet 協議原生支援（`whynet://`）**：
  - 同端口雙通道 **TLS 1.3 (TCP) + QUIC (UDP)** 混合加速
  - 支援四種加速模式：`hybrid`（RTT/負載加權動態分流 + 小包雙路競速 + 零斷流故障轉移）、`race`（雙路冗餘低延遲）、`udp`（QUIC 優先 + TLS 自動回落）、`tls`（純 TLS 1.3）
  - 支援原生 UDP 轉發（QUIC Datagrams + TLS 自動回落）與 `pinSHA256` 證書指紋固定
  - 配合 [whypuss/why666](https://github.com/whypuss/why666) 一鍵安裝腳本：`why666 add whynet`
- **原生四核心融合**：WhyNet + `sing-box v1.14.4` + `Xray-core` + `Mihomo`（內建 17 套 `.mrs` 智能分流規則與 MetaCubeXD 面板）
- **Android 原生 `VpnService` 全局 TUN**：支援 `android.net.VpnService` + `SCM_RIGHTS` TUN FD 傳遞與本機防迴環

## 本地自行編譯

```bash
bash scripts/build_apk.sh
```

## License

GPL-3.0
