// 同步的演示 URL 辅助函数。api.ts 在 MOCK 分支里直接调用它们——<img src> 与 <a download> 不经过
// http()，拿不到异步加载的 mock 路由——所以本文件必须零依赖：不能 import handler.ts / data.ts /
// workbench.ts，否则整个 mock 数据包会被拖进生产构建（next.config.mjs 总是内联 NEXT_PUBLIC_MOCK，
// loadMockHandler() 的 import() 才能在非 mock 构建里被整段裁掉）。
import type { TrafficCAKind } from "../types";

// 演示证书：演示模式没有代理，给一份明确标注「非真实证书」的占位文本，下载链路保持可用。
export function mockTrafficCAURL(kind: TrafficCAKind): string {
  const contents: Record<TrafficCAKind, string> = {
    mobileconfig:
      '<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict><key>PayloadDisplayName</key><string>ARTEX demo CA (not a real certificate)</string></dict></plist>\n',
    pem: "-----BEGIN CERTIFICATE-----\n(demo) ARTEX mock CA - not a real certificate\n-----END CERTIFICATE-----\n",
    cer: "(demo) DER placeholder - not a real certificate\n",
  };
  return `data:application/octet-stream;charset=utf-8,${encodeURIComponent(contents[kind])}`;
}

// 演示截图：<img> 不经过 http()，所以直接给一张内嵌的 SVG 手机画面。
const MOCK_DEVICE_SCREENSHOT = `<svg xmlns="http://www.w3.org/2000/svg" width="360" height="720" viewBox="0 0 360 720"><rect width="360" height="720" fill="#0b1120"/><rect width="360" height="40" fill="#111c33"/><text x="24" y="26" font-family="Menlo,monospace" font-size="14" fill="#cbd5e1">9:41</text><text x="336" y="26" text-anchor="end" font-family="Menlo,monospace" font-size="14" fill="#cbd5e1">5G 87%</text><text x="24" y="96" font-family="Helvetica,Arial,sans-serif" font-size="26" font-weight="600" fill="#f1f5f9">ARTEX target app</text><rect x="24" y="124" width="312" height="88" rx="12" fill="#1e293b"/><text x="44" y="160" font-family="Helvetica,Arial,sans-serif" font-size="15" fill="#94a3b8">Host</text><text x="44" y="186" font-family="Menlo,monospace" font-size="14" fill="#e2e8f0">api.acme.com</text><rect x="24" y="228" width="312" height="88" rx="12" fill="#1e293b"/><text x="44" y="264" font-family="Helvetica,Arial,sans-serif" font-size="15" fill="#94a3b8">Proxy</text><text x="44" y="290" font-family="Menlo,monospace" font-size="14" fill="#e2e8f0">192.168.1.10:8788</text><rect x="24" y="332" width="312" height="88" rx="12" fill="#1e293b"/><text x="44" y="368" font-family="Helvetica,Arial,sans-serif" font-size="15" fill="#94a3b8">CA</text><text x="44" y="394" font-family="Menlo,monospace" font-size="14" fill="#e2e8f0">artex.ca</text><rect x="24" y="628" width="312" height="48" rx="12" fill="#2563eb"/><text x="180" y="658" text-anchor="middle" font-family="Helvetica,Arial,sans-serif" font-size="16" font-weight="600" fill="#ffffff">Sign in</text></svg>`;

export function mockDeviceScreenshotURL(): string {
  return `data:image/svg+xml;charset=utf-8,${encodeURIComponent(MOCK_DEVICE_SCREENSHOT)}`;
}
