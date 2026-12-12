"""DNS engel belirtisi izleme. Resmi BTK karar sorgusu değildir."""
import argparse
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import Request, urlopen

RESOLVER = "195.46.158.3"
BLOCK_IP = "195.175.254.2"
STATE = Path(".state/status.json")


def resolve(domain):
    result = subprocess.run(
        ["dig", "+tcp", "@" + RESOLVER, domain, "A", "+time=4", "+tries=1", "+noall", "+answer", "+comments"],
        capture_output=True, text=True, timeout=12, check=True,
    )
    if "status: NOERROR" not in result.stdout:
        raise ValueError("DNS sorgusu başarılı değil")
    ips = re.findall(r"\sIN\s+A\s+(\d+\.\d+\.\d+\.\d+)", result.stdout)
    if not ips:
        raise ValueError("DNS yanıtında IPv4 adresi yok")
    return ips


def observe(domain):
    # Aynı sunucunun hem normal hem engel yanıtını verebildiğini her tur doğrula.
    good = resolve("google.com")
    blocked_control = resolve("discord.com")
    if BLOCK_IP in good or BLOCK_IP not in blocked_control:
        raise ValueError("Kontrol domainleri beklenen sonucu vermedi; kaynak doğrulanamadı")
    ips = resolve(domain)
    if BLOCK_IP in ips and len(set(ips)) != 1:
        raise ValueError("Çelişkili DNS yanıtı")
    return "blocked" if BLOCK_IP in ips else "no_dns_signal"


def advance(previous, status, domain):
    state = dict(previous) if previous.get("domain") == domain else {}
    count = state.get("count", 0) + 1 if state.get("candidate") == status else 1
    state.update(domain=domain, candidate=status, count=count)
    confirmed = state.get("confirmed")
    event = status if count >= 2 and confirmed != status else None
    return state, event


def notify(webhook, message):
    # URL'yi hata veya log çıktısına yazma; yönlendirmeleri takip etme.
    if not re.fullmatch(r"https://hooks\.slack\.com/services/[A-Za-z0-9/_-]+", webhook):
        raise ValueError("Slack webhook biçimi geçersiz")
    from urllib.request import HTTPRedirectHandler, build_opener
    class NoRedirect(HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None
    request = Request(webhook, data=json.dumps({"text": message}).encode(),
                      headers={"Content-Type": "application/json"}, method="POST")
    with build_opener(NoRedirect).open(request, timeout=15) as response:
        if response.status != 200 or response.read().strip() != b"ok":
            raise ValueError("Slack bildirimi doğrulanamadı")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--dry-run", action="store_true", help="Bildirim göndermez, durum kaydetmez")
    args = parser.parse_args()
    domain = os.environ.get("TARGET_DOMAIN", "").lower().strip()
    if not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", domain):
        raise ValueError("TARGET_DOMAIN geçerli bir alan adı olmalı")
    try:
        previous = json.loads(STATE.read_text()) if STATE.exists() else {}
        if not isinstance(previous, dict):
            raise ValueError("Durum dosyası geçersiz")
    except (OSError, json.JSONDecodeError):
        raise ValueError("Durum dosyası okunamadı")
    try:
        status = observe(domain)
    except Exception:
        # Hatalı tur, iki ardışık başarılı ölçüm arasına giremez.
        if not args.dry_run:
            previous.update(candidate="unknown", count=0)
            STATE.parent.mkdir(exist_ok=True)
            STATE.write_text(json.dumps(previous))
        raise ValueError("DNS kontrolü sonuçsuz; engel yok kabul edilmedi") from None
    print("DNS ölçümü:", status, "(resmi BTK kararı değildir)")
    if args.dry_run:
        return
    state, event = advance(previous, status, domain)
    if event:
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        if event == "blocked":
            text = f"⚠️ {domain}: DNS engel belirtisi iki ardışık kontrolde doğrulandı. Kaynak: {RESOLVER}. Resmi BTK karar sorgusu değildir. {now}"
        else:
            text = f"ℹ️ {domain}: iki ardışık kontrolde DNS engel belirtisi görülmedi. Bu sonuç Türkiye'den tam erişim veya BTK kararı olmadığı garantisi vermez. {now}"
        try:
            notify(os.environ.get("SLACK_WEBHOOK_URL", ""), text)
        except Exception:
            raise ValueError("Slack gönderimi başarısız; sonraki turda yeniden denenecek") from None
        state["confirmed"] = status
    state["checked_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    STATE.parent.mkdir(exist_ok=True)
    STATE.write_text(json.dumps(state))


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print("Kontrol tamamlanamadı:", type(error).__name__, file=sys.stderr)
        sys.exit(1)
