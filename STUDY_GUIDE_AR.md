# دليل المذاكرة الكامل — `soc-timeline-builder` v2

> أداة **Python** بدون أي مكتبات خارجية تدمج **win-live-triage + Web Logs (IIS / Apache / Nginx) + MDE / Sentinel + CrowdStrike Falcon + FortiSIEM + EZTools / KAPE** في **Timeline زمني موحّد** مع **تقرير HTML تفاعلي + IOC Extractor + Summary Markdown** جاهز للـ Ticket!

---

## 1) كل المخرجات الـ 6 اللي الأداة بتطلعها

| الملف | استخدامه في الشغل |
| --- | --- |
| `timeline.csv` | تفتحه في **Timeline Explorer** أو Excel. |
| `timeline.jsonl` | لو هتقرأه باسكريبت أو `jq` أو تدخّله SIEM. |
| `timeline.html` | **تقرير تفاعلي Dark Mode** فيه: **Activity Histogram** (رسم بياني لكل دقيقة)، بحث فوري، فلاتر (`Source` / `Tactic` / `Severity`)، تحويل توقيت (**UTC / القاهرة UTC+2 / السعودية UTC+3**)، جدول **IOCs** قابل للفتح، وزر **Export Filtered CSV**! |
| `summary.md` | **ملخص حادثة جاهز copy-paste** للـ Ticket أو Escalation أو Write-up! |
| `iocs.csv` / `iocs.json` | استخراج أوتوماتيك للـ **Public IPs / Domains / URLs / SHA-256** ومعاها نسخة **Defanged** (`hxxps://`, `[.]`). |

---

## 2) الـ Demo الكامل (`sample_data/`)
الـ `sample_data` دلوقتي فيه قصة حادثة متكاملة من **8 مصادر مختلفة**:
1. **Apache/Nginx** (`sample_access.log`): محاولة `../../etc/passwd` بـ `sqlmap/1.8` → `500`
2. **IIS W3C** (`sample_iis.log`): طلب `POST /uploads/check.aspx?cmd=whoami` → `500`
3. **Edge Browser History** (`browser_history.csv`)
4. **Edge Browser Download** (`browser_downloads.csv`)
5. **Process Tree** (`processes.csv`): `explorer.exe -> powershell.exe -w hidden`
6. **CrowdStrike Falcon** (`falcon_export.csv`): `ProcessRollup2` + `NetworkConnectIP4`
7. **MDE** (`mde_export.csv`): `ConnectionSuccess`
8. **FortiSIEM** (`fortisiem_export.csv`): خروج HTTPS على `443`
9. **Windows Event Logs** (`events_highlights.csv`): `EID 4698` ثم `Defender EID 1116`

جرّبه بأمر واحد:
```powershell
cd soc-timeline-builder
python timeline_builder.py sample_data -o timeline_out --dedup
```
وافتح `timeline_out\timeline.html` و `timeline_out\summary.md`!

---

## 3) فلاتر الشفت السريعة
```powershell
# Pivot ±10 دقائق حوالين لحظة الأليرت
python timeline_builder.py sample_data -o timeline_out --around "2026-12-27T09:57:00Z" --window-minutes 10 --dedup

# عرض الأحداث الخطيرة/المتوسطة فقط
python timeline_builder.py sample_data -o timeline_out --only-flagged

# فلترة بـ Tactic معينة
python timeline_builder.py sample_data -o timeline_out --tactic execution --tactic persistence

# فلترة بـ Source
python timeline_builder.py sample_data -o timeline_out --source weblog --source fortisiem
```
