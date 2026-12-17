# REA-проход 1: live-view JSON-заголовок — где формируется

Дата: 2026-10-25, Europe/Belgrade. Второй независимый агент, team task `task-72`. Метод: capstone 5.0.7 + `objdump`; поиск строк/шаблонов и xref-анализ. Read-only; камера/прибор не использовались. **[Проверено на камере: нет.]**

Evidence: [`evidence/rea-liveview-first-pass.json`](../evidence/rea-liveview-first-pass.json), [`evidence/rea-liveview-second-pass.json`](../evidence/rea-liveview-second-pass.json).

Контекст клиента: первые 2048 байт каждого JPEG-кадра — JSON (ISO/WB/VideoFormat и т.п.), null-padded; парсер `_parse_live_metadata` в `../yi-m1-remote-control/app/camera_session.py`.

---

## 1. (a) Шаблоны JSON-заголовка в прошивке

[Статически, positive control] Строки найдены: в `.rodata` — 9 участков с `{"ExposureMode":"Aperture",...}`:

| адрес начала | значения (пример) |
|---|---|
| `0x7038e0` | FNumber 3.2, ISO 100, Shutter 1/1600s, WBModel Sunny |
| `0x723088` | FNumber 3.5, ISO 200, Shutter 1/320s, WBModel Auto |
| `0x745144` | FNumber 2.2, ISO 200, Shutter 1/1250s, WBModel CWB, WB 5000 |
| `0x770aec` | FNumber 5.6, ISO 800, Shutter 1/60s |
| `0x7ac190` | FNumber 1.8, ISO 100, Shutter 1/500s |
| `0x7cc9c8` | FNumber 5.6, ISO 100, Shutter 1/30s |
| `0x7e95a4` | FNumber 6.3, ISO 200, Shutter 1/320s |
| `0x80e2ec` | FNumber 3.2, ISO 100, Shutter 1/200s, MeteringMode CenterWeighted |
| `0x82fe48` | FNumber 2.5, ISO 200, Shutter 1/1000s |

[Статически] Каждый шаблон — полный JSON-объект (`ExposureMode,FNumber,ISO,MeteringMode,FocusMode,ShutterSpeed,EV,WBModel,WB,ImageAspect,FocalLength,Flashing,Lens,Model,Attachment`) и **далее ~2048 байт NUL-паддинга** — ровно как описывает клиент (2048-байтный заголовок, null-padded).

[Статически, ключевое] На эти адреса **нет ни одной ссылки из ARM-кода** (ни literal-загрузок, ни `ADR`). Зато весь регион `0x6b7xxx–0x840xxx`, в котором они лежат, — это **медиаданные/JPEG-блоб**, на который есть ~1997 literal-ссылок из медиа-функций `0x16a–0x22a` (JPEG/медиа-конвейер в main). 

[Статически] Вывод (a): заголовок **не сериализуется ARM-кодом** (нет `sprintf`-формата с полями и нет обращений к шаблонам); это **статические данные медиа-компонента** — по всей видимости, шаблоны/структуры, которые потребляет медиа-подсистема (суб-CPU/JPEG-энкодер) и подставляет в поток. Реальная генерация per-frame заголовка, вероятно, происходит **вне ARM-кода** (медиа-компонент).

## 2. Смежный ARM-код live-view

[Статически] В main есть ARM-код управления live-view: модуль `0x162xxx` — строка `start liveview success` (`0x162de8`), `stop liveview success/failed` (`0x6b91bc/0x6b91d2`), JSON-формат фокуса `{"Posx":"%d","Posy":"%d"}` (`0x162dcc`); старт вызывает `0x14deec(r0=0x63)` (уведомление медиа/сервиса).

[Статически] В прошивке есть сетевой стек (lwIP-стиль) — строки в rodata: `socket` (`0x5265d1`), `bind` (`0x526580`), `recvfrom` (`0x5267e0`), `sendto` (`0x5268c4`). Т.е. сетевой стек и отправка — в main.

[Статически] Константы размера фрагмента (1400/1472/1500) в функциях не найдены; есть общие `0x400/0x800`-чанки, но привязка к live-view в этом проходе не локализована.

## 3. Критика собственного вывода (проход 1)

* «Заголовок не сериализуется ARM» — вывод из отсутствия xref на 9 шаблонов; не исключено, что ARM строит заголовок **из других** строк (поля собираются по отдельности) — поиск format-строк с полями (например, `"ISO":"%`) не дал совпадений, но полный поиск по всем строкам не исчерпан.
* Шаблоны могут быть **тестовыми векторами** медиа-конвейера, а не per-frame данными; тогда реальный заголовок собирается в суб-CPU полностью.
* Клиентские «вытеснено свежим»/«недобрано» — это **клиентская** сборка (телефон), не камера; к коду камеры отношения не имеют.
* Всё — статика; live-view поток не снимался.
