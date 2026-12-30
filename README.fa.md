**Based on Bridge by m4hdisa: https://github.com/m4hdisa/Bridge-Android**

<div dir="rtl">

# بولدوزر برای اندروید

[![دانلود APK](https://img.shields.io/badge/Download-APK-16a34a?style=for-the-badge&logo=android&logoColor=white)](https://github.com/esbtc/Bridge-Android/releases)
[![نسخه‌ها](https://img.shields.io/github/v/release/esbtc/Bridge-Android?include_prereleases&label=release&color=16a34a)](https://github.com/esbtc/Bridge-Android/releases)

[English](README.md) · **فارسی**

بولدوزر نسخه‌ی تغییریافته‌ی Bridge است، **نه Bridge رسمی**، و سازنده‌ی Bridge آن را نساخته یا تأیید نکرده است.
کنار Bridge، به‌عنوان برنامه‌ای جدا (`io.github.esbtc.bulldozer`)، نصب می‌شود.

## دانلود

نسخه‌های آزمایشی به‌صورت پیش‌انتشار در [**صفحه‌ی انتشارهای esbtc/Bridge-Android**](https://github.com/esbtc/Bridge-Android/releases) منتشر می‌شوند.
برای تقریباً همه‌ی گوشی‌ها فایل `app-arm64-v8a-debug.apk` را بگیرید؛ `armeabi-v7a` برای گوشی‌های قدیمی ۳۲ بیتی و `x86_64` برای شبیه‌سازهاست. هر انتشار چک‌سام SHA-256 فایل‌ها را دارد.

## چه چیزهایی به Bridge افزوده شده

- **کانفیگ‌های AmneziaWG و WireGuard خودتان**: متن یا فایل ‎`.conf` را در صفحه‌ی سرورها بچسبانید یا انتخاب کنید (خط‌به‌خط بررسی می‌شود، یک Peer).
- **کلیدهای `vpn://` برنامه‌ی AmneziaVPN**: کلید سرور شخصی، یا کلید Amnezia Free که بولدوزر برایش کلید WireGuard خودش را می‌سازد و کانفیگ را از API خود Amnezia می‌گیرد.
- **Geph**: با حساب رایگانی که خودش می‌سازد، یا کد حساب خودتان.
- **خروجی‌های عمومی پشت WARP** که با امتیاز کیفیت آی‌پی رتبه‌بندی می‌شوند، به روش ipcheck.ing.
- **کلید قطع اضطراری**، خروجی‌های محبوب، صدای اتصال، و بررسی در ipcheck.ing داخل برنامه از راه تونل.

بقیه (WARP رایگان، Firefox VPN، یابنده‌ی SNI، سرورهای V2Ray / Xray / sing-box خودتان) از Bridge آمده است؛
برای توضیحشان [README خود Bridge](https://github.com/m4hdisa/Bridge-Android/blob/main/README.fa.md) را ببینید.

## حریم خصوصی و امنیت

سرورها و تنظیمات شما روی گوشی می‌مانند. برای امتیاز دادن به خروجی‌ها، بولدوزر آی‌پی خروجی (نه آی‌پی شما) را از راه تونل به سرویس‌های بررسی آی‌پی می‌فرستد. محدودیت‌های شناخته‌شده در [docs/SECURITY.md](docs/SECURITY.md) آمده‌اند.

## مجوز و اعتبار

بولدوزر [مجوز](LICENSE) Bridge را نگه می‌دارد. اجزای آن (sing-box، Xray-core، Aether، Psiphon، Geph، Lantern، هسته‌ی Arman VPN و دیگران) مجوزهای خودشان را دارند. Geph، Amnezia، Mozilla، Cloudflare و سازندگان فهرست کانفیگ‌ها بولدوزر را تأیید نکرده‌اند.

</div>
