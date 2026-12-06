"""
Автоматизированный мониторинг и реагирование на угрозы.

Источники данных:
    1) логи Suricata (logs/eve.json)  - алерты и DNS-запросы
    2) API VirusTotal                 - репутация подозрительных внешних IP

Что делает скрипт:
    - читает лог и ищет подозрительные IP (много алертов, критичный алерт,
    слишком много DNS-запросов);
    - проверяет внешние подозрительные IP через VirusTotal;
    - реагирует: имитирует блокировку IP / отправляет уведомление
    (в консоль и, если настроено, в Telegram);
    - сохраняет отчёт report.json и график chart.png в папку Results/.

Ключи берутся из переменных окружения:
    VT_API_KEY          - ключ VirusTotal
    TELEGRAM_BOT_TOKEN  - (необязательно) токен бота
    TELEGRAM_CHAT_ID    - (необязательно) id чата
"""

import ipaddress
import json
import os
import sys
import textwrap
import time

import matplotlib

matplotlib.use("Agg")  # рисуем в файл, окно не нужно
import matplotlib.dates as mdates
import matplotlib.pyplot as plt
import pandas as pd
import requests

# ---------- Настройки ----------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_PATH = os.path.join(BASE_DIR, "logs", "eve.json")
RESULTS_DIR = os.path.join(BASE_DIR, "Results")
REPORT_PATH = os.path.join(RESULTS_DIR, "report.json")
CHART_PATH = os.path.join(RESULTS_DIR, "chart.png")

ALERTS_LIMIT = 4        # столько алертов и больше - подозрительно
DNS_LIMIT = 20          # столько DNS-запросов и больше - подозрительно
VT_MALICIOUS_LIMIT = 3  # столько антивирусных движков VT считают IP вредоносным
VT_MAX_LOOKUPS = None   # None - проверять все внешние IP (бесплатный VT: ~4 запроса в минуту, поэтому долго)
VT_PAUSE_SEC = 16       # пауза между запросами к VT

MAX_THREATS = None       # None - разбирать все найденные угрозы; число - только самые активные
TRUSTED_IPS = {"8.8.8.8", "8.8.4.4", "1.1.1.1"}  # публичные DNS: их не блокируем

VT_API_KEY = os.getenv("VT_API_KEY")
TG_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN")
TG_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID")


# ---------- Этап 1. Сбор данных ----------
def load_suricata_log(path):
    """Читает eve.json в таблицу pandas."""
    rows = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                e = json.loads(line)
            except json.JSONDecodeError:
                continue  # битую строку пропускаем
            rows.append({
                "timestamp": e.get("timestamp"),
                "event_type": e.get("event_type"),
                "src_ip": e.get("src_ip"),
                "dest_port": e.get("dest_port"),
                "signature": e.get("alert", {}).get("signature"),
                "severity": e.get("alert", {}).get("severity"),
                "dns_query": e.get("dns", {}).get("rrname"),
            })
    return pd.DataFrame(rows)


class VTAuthError(Exception):
    """Ключ VirusTotal не принят"""


def check_ip_virustotal(ip):
    """Спрашивает у VirusTotal репутацию IP"""
    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    for _ in range(3):
        try:
            r = requests.get(url, headers={"x-apikey": VT_API_KEY}, timeout=15)
            if r.status_code in (401, 403):
                raise VTAuthError("ключ VirusTotal не принят")
            if r.status_code == 429:  # превышен лимит запросов в минуту
                print("  [VT] Лимит запросов, жду 60 секунд...")
                time.sleep(60)
                continue
            r.raise_for_status()
            stats = r.json()["data"]["attributes"]["last_analysis_stats"]
            return {"malicious": stats.get("malicious", 0),
                    "suspicious": stats.get("suspicious", 0)}
        except (requests.exceptions.RequestException, KeyError, ValueError) as e:
            print(f"  [VT] Ошибка для {ip}: {e}")
            return None
    print(f"  [VT] {ip}: лимит не снялся, пропускаю")
    return None


# ---------- Этап 2. Анализ ----------
def find_suspicious_ips(df):
    """Считает события по каждому IP и применяет простые правила"""
    alerts = df[df["event_type"] == "alert"]
    dns = df[df["event_type"] == "dns"]

    stats = pd.DataFrame({
        "alerts": alerts.groupby("src_ip").size(),
        "critical_alerts": alerts[alerts["severity"] == 1].groupby("src_ip").size(),
        "dns_queries": dns.groupby("src_ip").size(),
    }).fillna(0).astype(int)
    stats["total_events"] = stats["alerts"] + stats["dns_queries"]

    result = []
    for ip, row in stats.iterrows():
        if ip in TRUSTED_IPS:
            continue
        reasons = []
        if row["critical_alerts"] > 0:
            reasons.append(f"критичных алертов (severity 1): {row['critical_alerts']}")
        if row["alerts"] >= ALERTS_LIMIT:
            reasons.append(f"всего алертов: {row['alerts']}")
        if row["dns_queries"] >= DNS_LIMIT:
            reasons.append(f"DNS-запросов: {row['dns_queries']}")
        if reasons:
            result.append({
                "ip": ip,
                "internal": ipaddress.ip_address(ip).is_private,
                "alerts": int(row["alerts"]),
                "critical_alerts": int(row["critical_alerts"]),
                "dns_queries": int(row["dns_queries"]),
                "total_events": int(row["total_events"]),
                "reasons": reasons,
                "vt_malicious": None,
                "vt_suspicious": None,
                "action": None,
            })
    result.sort(key=lambda x: x["total_events"], reverse=True)
    return result


def enrich_with_virustotal(threats):
    """Проверяет внешние подозрительные IP в VirusTotal"""
    if not VT_API_KEY:
        print("[VT] Переменная VT_API_KEY не задана - проверка VirusTotal пропущена.")
        return
    external = [t for t in threats if not t["internal"]][:VT_MAX_LOOKUPS]
    total = len(external)
    print(f"[VT] Внешних IP для проверки: {total}, это займёт примерно {total * VT_PAUSE_SEC // 60 + 1} мин. "
          f"Ctrl+C - прервать проверку.")
    try:
        for i, t in enumerate(external, start=1):
            info = check_ip_virustotal(t["ip"])
            if info:
                t["vt_malicious"] = info["malicious"]
                t["vt_suspicious"] = info["suspicious"]
                print(f"[VT] ({i}/{total}) {t['ip']:<16} вредоносный: {info['malicious']}, "
                      f"подозрительный: {info['suspicious']}")
                if info["malicious"] >= VT_MALICIOUS_LIMIT:
                    t["reasons"].append(f"VirusTotal: вредоносный для {info['malicious']} движков")
            else:
                print(f"[VT] ({i}/{total}) {t['ip']:<16} нет данных")
            if i < total:
                time.sleep(VT_PAUSE_SEC)
    except VTAuthError as e:
        print(f"[VT] Проверка остановлена: {e}.")
    except KeyboardInterrupt:
        print("\n[VT] Проверка прервана, продолжаю с тем, что успели получить.")


# ---------- Этап 3. Реагирование ----------
def send_telegram(text):
    if not TG_TOKEN or not TG_CHAT_ID:
        print("[Telegram] Не настроен (нет TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID) - значит алерты только в консоль")
        return
    url = f"https://api.telegram.org/bot{TG_TOKEN}/sendMessage"
    try:
        r = requests.post(url, data={"chat_id": TG_CHAT_ID, "text": text}, timeout=10)
        r.raise_for_status()
        print("[Telegram] Уведомление отправлено.")
    except requests.exceptions.RequestException as e:
        print(f"[Telegram] Ошибка отправки: {e}")


def respond(threats):
    """Внешний IP - имитируем блокировку, внутренний хост - уведомляем администратора"""
    lines = []
    for t in threats:
        summary = f"алертов: {t['alerts']} (из них критичных: {t['critical_alerts']})"
        if t["dns_queries"]:
            summary += f", DNS-запросов: {t['dns_queries']}"
        if t["vt_malicious"] is not None:
            summary += f", VirusTotal: вредоносный для {t['vt_malicious']} движков"
        if t["internal"]:
            t["action"] = "NOTIFY"
            print(f"{'[УВЕДОМЛЕНИЕ]':<15}{t['ip']:<16}(внутренний хост) {summary}")
        else:
            t["action"] = "BLOCK"
            print(f"{'[БЛОКИРОВКА]':<15}{t['ip']:<16}{summary}")
            print(f"{'':<15}имитация: iptables -A INPUT -s {t['ip']} -j DROP")
        lines.append(f"{t['action']} {t['ip']}: {summary}")
    if threats:
        send_telegram("Найдены угрозы:\n" + "\n".join(lines))


# ---------- Этап 4. Отчёт и график ----------
def make_summary(threats):
    """Итоговые числа для консоли и отчёта"""
    return {
        "block": sum(t["action"] == "BLOCK" for t in threats),
        "notify": sum(t["action"] == "NOTIFY" for t in threats),
        "vt_checked": sum(t["vt_malicious"] is not None for t in threats),
        "vt_flagged": sum((t["vt_malicious"] or 0) >= VT_MALICIOUS_LIMIT for t in threats),
    }


def save_report(threats, total_events, total_found):
    report = {
        "total_events_analyzed": total_events,
        "threats_found": total_found,
        "threats_in_report": len(threats),
        "summary": make_summary(threats),
        "threats": threats,
    }
    os.makedirs(RESULTS_DIR, exist_ok=True)
    with open(REPORT_PATH, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    print(f"Отчёт сохранён: {REPORT_PATH}")


def save_chart(threats, df, total_found):
    """Одна картинка из 4 графиков: топ IP, серьёзность алертов, топ сигнатур, события по времени"""
    fig, ((ax1, ax2), (ax3, ax4)) = plt.subplots(2, 2, figsize=(15, 9))
    alerts = df[df["event_type"] == "alert"]

    # 1. Топ-5 подозрительных IP (алерты + DNS) с принятым действием и данными VirusTotal
    top = threats[:5][::-1]  # самый активный IP будет сверху
    labels = []
    for t in top:
        label = f"{t['ip']}\n{t['action']}"
        if t["vt_malicious"] is not None:
            label += f" | VT: {t['vt_malicious']}"
        labels.append(label)
    a_cnt = [t["alerts"] for t in top]
    d_cnt = [t["dns_queries"] for t in top]
    ax1.barh(labels, a_cnt, color="tab:red", label="Алерты Suricata")
    if sum(d_cnt) > 0:
        ax1.barh(labels, d_cnt, left=a_cnt, color="tab:blue", label="DNS-запросы")
    for i, t in enumerate(top):
        ax1.text(t["total_events"], i, f" {t['total_events']}", va="center")
    ax1.set_xlim(0, max(t["total_events"] for t in top) * 1.12)
    ax1.set_title("Топ-5 подозрительных IP (действие и оценка VirusTotal)")
    ax1.set_xlabel("Количество событий")
    ax1.legend(loc="lower right")

    # 2. Алерты по серьёзности
    sev = alerts["severity"].value_counts().reindex([1, 2, 3], fill_value=0)
    names = ["1 (критичный)", "2 (средний)", "3 (низкий)"]
    bars = ax2.bar(names, sev.values, color=["tab:red", "tab:orange", "tab:green"])
    ax2.bar_label(bars)
    ax2.set_title("Алерты Suricata по серьёзности")
    ax2.set_ylabel("Количество алертов")

    # 3. Топ-5 сигнатур алертов
    sigs = alerts["signature"].value_counts().head(5)[::-1]
    short = [textwrap.shorten(str(x), width=60, placeholder="...") for x in sigs.index]
    bars = ax3.barh(short, sigs.values, color="tab:purple")
    ax3.bar_label(bars, padding=3)
    ax3.set_xlim(0, sigs.max() * 1.12)
    ax3.set_title("Топ-5 сигнатур алертов")
    ax3.set_xlabel("Количество алертов")

    # 4. События по времени
    tl = df.assign(ts=pd.to_datetime(df["timestamp"], errors="coerce", utc=True, format="ISO8601"))
    tl = tl.dropna(subset=["ts"])
    if tl.empty:
        ax4.text(0.5, 0.5, "Нет данных о времени", ha="center", va="center")
    else:
        span = tl["ts"].max() - tl["ts"].min()
        freq = next((f for f in ["1min", "5min", "15min", "1h", "6h"]
                    if span / pd.Timedelta(f) <= 60), "1D")
        counts = (tl.groupby([pd.Grouper(key="ts", freq=freq), "event_type"]).size()
                .unstack(fill_value=0))
        names = {"alert": "Алерты", "dns": "DNS-запросы"}
        colors = {"alert": "tab:red", "dns": "tab:blue"}
        for col in names:
            if col in counts:
                ax4.plot(counts.index, counts[col], label=names[col], color=colors[col],
                        marker="o", markersize=3)
        locator = mdates.AutoDateLocator()
        ax4.xaxis.set_major_locator(locator)
        ax4.xaxis.set_major_formatter(mdates.ConciseDateFormatter(locator))
        ax4.legend()
    ax4.set_title("События во времени (UTC)")
    ax4.set_xlabel("Время")
    ax4.set_ylabel("Событий за интервал")

    fig.suptitle(f"Мониторинг угроз: проанализировано событий — {len(df)}, найдено угроз — {total_found}",
                fontsize=14)
    plt.tight_layout(rect=(0, 0, 1, 0.96))
    os.makedirs(RESULTS_DIR, exist_ok=True)
    fig.savefig(CHART_PATH, dpi=150)
    plt.close(fig)
    print(f"График сохранён: {CHART_PATH}")


# ---------- Точка входа ----------
def main():
    print("=" * 60)
    print("Мониторинг угроз: Suricata + VirusTotal")
    print("=" * 60)

    if not os.path.exists(LOG_PATH):
        print(f"Не найден лог: {LOG_PATH}")
        return
    df = load_suricata_log(LOG_PATH)
    print(f"Загружено событий из лога: {len(df)}")

    print(f"Правила: критичный алерт (severity 1) или алертов >= {ALERTS_LIMIT} или DNS-запросов >= {DNS_LIMIT}")
    all_threats = find_suspicious_ips(df)
    total_found = len(all_threats)
    print(f"Подозрительных IP найдено: {total_found}")
    if not all_threats:
        print("Угроз нет.")
        return
    threats = all_threats[:MAX_THREATS]
    if MAX_THREATS and total_found > MAX_THREATS:
        print(f"Разбираем {MAX_THREATS} самых активных, остальные {total_found - MAX_THREATS} пропускаем.")
    print()

    enrich_with_virustotal(threats)
    print()
    respond(threats)
    sm = make_summary(threats)
    print(f"\nИтого: блокировок (имитация) - {sm['block']}, уведомлений - {sm['notify']}, "
          f"проверено в VirusTotal - {sm['vt_checked']}, из них вредоносных - {sm['vt_flagged']}")
    print()
    save_report(threats, len(df), total_found)
    save_chart(threats, df, total_found)


if __name__ == "__main__":
    main()
