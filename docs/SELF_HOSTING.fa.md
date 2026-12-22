# راه‌اندازی دسترسی از راه دور با ID (بدون Tailscale)

نیاز دارید به: یک VPS لینوکسی با IP عمومی، یک دامنه که به آن اشاره کند (مرورگر برای این کار HTTPS لازم دارد)،
و یک کامپیوتر لینوکسی (Omarchy / Hyprland) که می‌خواهید کنترلش کنید.
در همه‌ی دستورها `remote.example.com` را با دامنه‌ی خودتان عوض کنید.

## ۱. سرور (VPS)

```sh
sudo apt install golang-go coturn caddy git      # Go 1.22 یا بالاتر
git clone https://github.com/ParsaAnsariAminjan/tailremote.git
cd tailremote/server
go build -o tailremote-rendezvous .
sudo install -m755 tailremote-rendezvous /usr/local/bin/
cd ..
sudo mkdir -p /opt/tailremote /etc/tailremote
sudo cp -r web /opt/tailremote/
sudo cp deploy/rendezvous.env /etc/tailremote/
sudo cp deploy/turnserver.conf /etc/turnserver.conf
sudo cp deploy/Caddyfile /etc/caddy/Caddyfile
sudo cp deploy/tailremote-rendezvous.service /etc/systemd/system/
```

دو رمز تصادفی بسازید (`openssl rand -hex 24` را دو بار اجرا کنید) و جایگزین `CHANGE_ME_...` کنید:

- رمز TURN باید در `/etc/turnserver.conf` و `/etc/tailremote/rendezvous.env` **یکی** باشد.
- کلید ثبت‌نام فقط در `rendezvous.env` و روی کامپیوترهای خودتان قرار می‌گیرد.

دامنه را در `rendezvous.env`، `turnserver.conf` و `Caddyfile` هم بگذارید. بعد:

```sh
sudo chmod 600 /etc/tailremote/rendezvous.env
sudo systemctl daemon-reload
sudo systemctl enable --now tailremote-rendezvous coturn
sudo systemctl restart caddy
```

در فایروال این پورت‌ها را باز کنید: `80/tcp`، `443/tcp`، `3478/tcp`، `3478/udp` و `49160-49300/udp`.

## ۲. کامپیوتری که کنترل می‌شود (لینوکس)

نسخه‌ی تغییریافته را از سورس بسازید (پیش‌نیازها در `docs/DEVELOPMENT.md`):

```sh
cmake -S linux -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
TAILREMOTE_REGISTER_KEY=کلید_ثبت_نام ./build/tailremote up --rendezvous https://remote.example.com --web-dir web
```

در ترمینال دیگر:

```sh
./build/tailremote rendezvous id             # شناسه‌ی ۹ رقمی
./build/tailremote rendezvous set-password   # رمز دسترسی بدون حضور (حداقل ۱۰ نویسه)
./build/tailremote rendezvous accept         # قبول درخواست بدون رمز
./build/tailremote rendezvous reject
```

برای اجرای دائمی با سرویس systemd کاربر، دستور `systemctl --user edit tailremote-host` را بزنید و این‌ها را اضافه کنید:

```ini
[Service]
Environment=TAILREMOTE_RENDEZVOUS=https://remote.example.com
Environment=TAILREMOTE_REGISTER_KEY=کلید_ثبت_نام
```

## ۲ (ویندوز). کامپیوتر ویندوزی

نسخه‌ی تغییریافته را از سورس با Visual Studio بسازید (پیش‌نیازها در `docs/DEVELOPMENT.md`). بعد با `tailremote-cli`:

```bat
tailremote-cli rendezvous server https://remote.example.com کلید_ثبت_نام
tailremote-cli stop
tailremote-cli start
tailremote-cli rendezvous id
tailremote-cli rendezvous set-password
```

درخواست‌های بدون رمز به‌صورت یک پنجره‌ی Yes/No روی دسکتاپ نشان داده می‌شوند و بعد از ۶۰ ثانیه رد می‌شوند.
غیرفعال‌کردن: `tailremote-cli rendezvous off`.

**توجه:** agent ویندوز فقط با mingw کامپایل شده و هنوز با MSVC ساخته یا روی ویندوز اجرا نشده است.

## ۳. اتصال

در هر مرورگری `https://remote.example.com` را باز کنید، ID را وارد کنید و رمز را بزنید
(یا خالی بگذارید تا صاحب سیستم Accept کند).

## محدودیت‌های فعلی

- هاست **لینوکس** و **ویندوز** از ID پشتیبانی می‌کنند. macOS هنوز نه.
- انتقال فایل از راه دور کار نمی‌کند.
- اعلان Accept با `notify-send` است. در mako شاید دکمه‌ها دیده نشوند؛ از دستور `accept` یا رمز استفاده کنید.
- تصویر و کنترل روی سخت‌افزار واقعی و شبکه‌ی واقعی هنوز آزمایش نشده است.
