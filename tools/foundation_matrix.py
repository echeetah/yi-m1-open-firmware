#!/usr/bin/env python3
"""Publish item-by-item decoder-impact decisions backed by newly read bytes."""
import json
import re
from pathlib import Path
from trusted_image import OPEN, ROOT, sha

OUT=OPEN/'evidence/directive-p0'
E='revalidation-v3/revalidation.json'
# Status describes the old audit's conclusion after correction, NOT hardware readiness.
N='НЕ ИЗМЕНИЛОСЬ';C='ИЗМЕНИЛОСЬ';H='ТРЕБУЕТ ЖЕЛЕЗА'
ROWS16=[
 (N,'Размеры ESTEG по-прежнему заданы как 0x…, parser задаёт base=10; три тела не читаются как заявлено.','esteg_headers; windows.0x00191a74'),
 (N,'Formatter читает ip со стека и пишет stm ip,{r0,r2}; вызов с [sp]=0x22 остаётся неверным ABI.','windows.0x00155e0c; windows.0x0015560c'),
 (N,'База 0xc09b0000 — initialized .data; копия 64 KiB выходит за известный ESTEG-буфер на 0x8c00 и не сохраняется в файл.','derived/trusted/MANIFEST.json; esteg_headers'),
 (H,'Цепочка чтения/обновления DRAM сохраняется. Электронная экспозиция этим не доказана; физический эффект неизвестен.','windows.0x00371a88; windows.0x0038d6bc; windows.0x003c3fa8'),
 (H,'9 direct-branch candidates к setter, восемь обходят gate; универсальность не доказана. Нужны реальные HDMI-кадры.','branch_candidates.0x002152d8; windows.0x00213bbc'),
 (N,'Literal в 0x000bc8e8 указывает на строку XXXX CORPORATION, не на shutter-count.','windows.0x000bc830'),
 (N,'Новый ISO400 descriptor равен 5, исчезающий старший бит не является свидетельством HCG; физические числа не установлены.','iso; data_spans.0x005313cc'),
 (N,'Новые байты 0x008715d0: a80100000000210101002c02; байта slave 0x34 здесь нет. Consumer и реальная шина ещё нужны.','data_spans.0x008715d0'),
 (N,'Те же halfword-поля сравниваются с 320/240 и 720/480; трактовка channels/bit-depth неверна.','windows.0x00337b80'),
 (N,'Два DNG заново разобраны: 5200×3902, black=256, backward=1.4; декодер firmware не меняет эти файлы.','media'),
 (N,'В обоих MP4 avcC profile_idc=66, compatibility=0xe0; универсальный High Profile опровергается сохранёнными файлами.','mp4'),
 (N,'CSEM всё ещё читает +0xc и первое слово отдельно; CFLG читает +4/+8. Старый Markdown-SDK не становится готовым. Новое собственное ядро — другой артефакт.','windows.0x00198bbc; windows.0x00195690'),
 (H,'Таблица исправлена: 6da3 содержит слова 16/2/3. Старые ready/battery bits не следуют из неё; новое чтение характеристики не выполнялось.','gatt'),
 (N,'Прослеженные функции форматируют и выводят log; исправление байтов не превращает их в доказанный shell. Это ограничение доказательства, не глобальное отсутствие интерпретатора.','windows.0x00024e3c; windows.0x0000e718'),
 (H,'CP15 c6/c5 программируются как MPU-ветка; точную модель/ревизию и реальную boot-ветку файл сам не измеряет.','windows.0x00002420; windows.0x000027c0'),
 (H,'Пороговые градусы, времена readout и универсальный предел RAW не выведены из неизменных локальных ADC/счётчиков.','windows.0x00399964; windows.0x00019c18'),
 (N,'Отсутствие подписи/recovery по-прежнему нельзя гарантировать: BootROM не представлен, updater требует отдельной трассы.','source_identities; NEXT_RESEARCH_DIRECTIVE.md priority 1'),
 (N,'Повторный offline SDK replay сохраняет exception 1515, HTML при HTTP200 и потерю кадра. Уточнение: HTTP404 бросает HTTPError.','published_sdk_offline_regression'),
]

# Every top-level point/bullet of the 15 October audit, including document-only points.
ROWS15={
 7:(N,'Декодер не меняет тип доказательства: эта новая работа статическая/офлайн; старые обещания не получают аппаратного подтверждения.','scope'),
 8:(N,'Декомпиляция и эмуляция не становятся наблюдением на физической камере; текст Blueprint в этом проходе не переписывался.','scope'),
 9:(H,'Размер живого JPEG требует разбора сохранённого кадра/нового лога; спор 800×600/640×480 не решается моделью LZSS.','scope'),
 12:(N,'0x000861ac = 600000ca, branch target 0x00086334. Текущий общий patcher уже содержит исправленное expected; историческая ошибка Track6 остаётся исторической.','patch_originals; windows.0x00086190'),
 13:(C,'Компаратор остаётся, но до cmp r2,#11 изменились 11 байтов в 0x000874c0–0x000874d3: теперь subs-cascade. Старую привязку 1800 к режимам нельзя переносить; 37:33 и FAT32 не зависят от декодера.','windows.0x000874b0'),
 14:(N,'Поздний mov r0,#0 / call остаётся. Маска имеет альтернативные setters; универсальность Clean HDMI не доказана.','windows.0x00034b80; branch_candidates.0x002152d8'),
 15:(H,'В новом словаре есть 4K_30_LOW; фактический откат — прежнее наблюдение владельца, новый эксперимент не выполнен.','video_dictionary'),
 16:(H,'Имена VGA_240,720P_60,2880_24 присутствуют; это не измерение sensor output. Старое обещание работоспособности не восстановлено.','video_dictionary; windows.0x00086c80; windows.0x0018e764'),
 17:(C,'13 имён и их индексы пересчитаны; заголовок теперь id=14/count=13. Старые испорченные атрибуты сняты, наличие имён сохранено. Две указанные инструкции совпадают.','video_dictionary; windows.0x000874b0; windows.0x00034b80'),
 20:(N,'Нулевая ветка b1930 всё ещё идёт в MSC=4; значение 3 выбирает маршрут 8.','windows.0x000b1930'),
 21:(N,'В ARM-aligned скане два вызова wrapper 3fd764, прямых к 3fd778 нет; оба показанных caller передают 0. Это не исключает косвенный/NVRAM путь.','branch_candidates; windows.0x003fd764; windows.0x00150a64; windows.0x00019590'),
 22:(H,'Разные prerequisites путей c1938 и b1930 остаются; совместимость одного изменения #5→#8 в рантайме неизвестна.','windows.0x000c1938; windows.0x000b1930'),
 23:(N,'ESTEG-парсер по-прежнему читает выбранную категорию/буфер, а не произвольную запись USB-state; найденный SDK-list не является способом активации UVC.','windows.0x0000e9b4; windows.0x0000edc8; data_spans.0x0053117f'),
 24:(C,'11 байтов MJPEG frame template изменились; прежние значения descriptor не переносим. Задержка/совместимость ОС требуют железа.','data_spans.0x0085d94c'),
 25:(C,'Сами адреса UDC/dispatcher сохранились, но device descriptor содержит один изменённый байт. Глобальное отсутствие CDC/RNDIS по названиям не принимается как доказательство.','data_spans.0x0085d8ac; windows.0x000b1930'),
 28:(N,'Повторный вызов читает в ту же RAM-базу 0x5f439c00 с лимитом 0x7800; суммы размеров не доказывают накопление.','windows.0x0000edc8'),
 29:(N,'В исследованном штатном ESTEG-пути чтение не является переходом на payload; наличие других путей исполнения не объявляется опровергнутым полным графом.','windows.0x0000e9b4; windows.0x0000edc8'),
 30:(C,'Старый аудит сам категорично называл CPU ARM926; исправленная исходная .text сохраняет MPU-подобную ветку. Точный CPU неизвестен, отсутствие защиты не доказано.','windows.0x00002420; windows.0x000027c0'),
 31:(N,'Предложенный хук меняет .text по 0x0001dc20; чтение ESTEG не меняет эту инструкцию.','windows.0x0001dc18'),
 32:(N,'Размер/теги/последовательность чтения ESTEG остаются; предоставленные пакеты с hexadecimal datasize нарушают именно этот контракт.','windows.0x0000e9b4; windows.0x0000edc8; esteg_headers'),
 35:(C,'ldrh в 0x0001dc20 сохранилась. Но область 0x0043f479–0x0043f820 не содержится в трёх канонических секциях: нельзя назвать её 928 доказанными нулевыми байтами .text/code cave.','windows.0x0001dc18; data_spans.0x0043f479'),
 36:(H,'Коды событий не превращаются в идентификацию физических кнопок или одновременного нажатия; требуются mapping/контролируемый ввод.','windows.0x0001dc18'),
 37:(N,'В Wi-Fi entry сохраняются условие и UI-вызовы; безопасный произвольный контекст не установлен.','windows.0x00163868'),
 38:(N,'Изменение .text по-прежнему является модификацией firmware, а не доказанным бесшивочным хук-механизмом.','windows.0x0001dc18'),
 41:(H,'33.1 MB/s — оценка полезных пикселей, не доказательство доступного RAW-потока. Crop/binning sensor mode не измерены.','media'),
 42:(N,'Два адреса заново дизассемблированы: это разные кодовые области; прежнее имя одной задачи ими не доказывается.','windows.0x003eaf24; windows.0x0002d84c'),
 43:(H,'Формула/byte access без runtime RAM trace не определяют реальный RAW буфер; новый декодер не заменяет измерение.','scope'),
 46:(N,'SHA исходного контейнера и canonical секций зафиксированы; совпадение decoded bytes не доказывает идентичность encoding или принятие камерой.','derived/trusted/MANIFEST.json'),
 49:(H,'Token cache остаётся предположением между power cycles. Ни одного BLE-запроса в этом проходе не отправлялось.','gatt'),
 54:(N,'45 пар имён/обработчиков заново прочитаны; старый повреждённый terminator ChangeCurrentFrame исправлен.','http; search.ChangeCurrentFrame'),
 55:(N,'Имена параметров требуют consumer-specific семантики; пересчитаны dictionary/обработчики и Resolution как положительный контроль, прежние назначения не расширяются.','http; search.Resolution; video_dictionary'),
 56:(N,'StartMovieStream заново прочитан: путь проверяет три параметра; это не запуск на камере.','windows.0x00155f88'),
 57:(N,'Область формирования metadata заново прочитана; имена JSON не являются доказательством физических диапазонов значений.','windows.0x00153278'),
 60:(C,'RAWJ-S/M/L подтверждены новым поиском с контролем Resolution; RAW+JPG и Fluorescent не найдены как точные NUL-строки. Исправление аудита: отсутствие строки не доказывает невозможность алиаса в parser.','search; windows.0x00152790'),
 65:(N,'3eaf24 и 2ea2f4 пересчитаны; сборка UDP-заголовка этими адресами не доказана. Один literal порта не определяет socket binding.','windows.0x003eaf24; windows.0x002ea2f4; windows.0x000e6fbc'),
 66:(N,'Этот вывод про происхождение клиентского кода не зависит от декодера; существующий SDK regression выполняет опубликованный класс, не реконструкцию сервера.','published_sdk_offline_regression'),
 67:(H,'Поведение команд сохраняется как исторические наблюдения, новый опыт отсутствует; строки/register table не доказывают эффект.','http; windows.0x00155f88'),
 68:(H,'Требование keep-alive и его socket/platform prerequisites не выводятся из LZSS. Реальная проверка нужна отдельно.','published_sdk_offline_regression'),
 69:(H,'UI/radio/chip/IP/качество и примеры ответов остаются недоказанными в заданных границах. Имена команд не удостоверяют эти эффекты.','http'),
 70:(C,'Повторный mock подтверждает HTML при 200, exception 1515 и потерю кадра. Старое blanket-утверждение про HTML при 404 отозвано: urllib бросает HTTPError.','published_sdk_offline_regression'),
 74:(N,'Новый словарь содержит 13 значений, включая 1920_24 и 2880_24; Resolution/45 команд не являются новым открытием.','video_dictionary; http; search.Resolution'),
}


def main():
    proof=json.loads((OUT/E).read_text())
    src16=ROOT/'agent-tasks/audit-2026-10-16/AUDIT_REPORT_RU.md'
    lines=src16.read_text().splitlines()
    start=next(i for i,x in enumerate(lines) if x.startswith('## 3.'))
    end=next(i for i,x in enumerate(lines) if x.startswith('## 4.'))
    old16=[(i+1,x.split('|')[1].strip()) for i,x in enumerate(lines) if start<i<end and x.startswith('| ')][1:]
    assert len(old16)==len(ROWS16)==18
    result=dict(scope='impact of corrected decoder on every enumerated old audit point',
                evidence=E,evidence_sha256=sha((OUT/E).read_bytes()),audit16=[],audit15=[])
    for i,((line,before),(status,after,ref)) in enumerate(zip(old16,ROWS16),1):
        result['audit16'].append(dict(id=f'A16-{i:02}',source_line=line,before=before,status=status,
                                      after='[статически] '+after,evidence=ref))
    src15=ROOT/'agent-tasks/AUDIT_2026-10-15.md'
    head=''
    for i,line in enumerate(src15.read_text().splitlines(),1):
        if line.startswith('##'): head=line.lstrip('# ')
        if re.match(r'^(?:\d+\. |[-] )',line):
            assert i in ROWS15,('uncovered audit point',i)
            status,after,ref=ROWS15[i]
            result['audit15'].append(dict(id=f'A15-L{i:02}',source_line=i,section=head,before=line,
                                          status=status,after='[статически] '+after,evidence=ref))
    assert len(result['audit15'])==len(ROWS15)==41
    assert len(proof['http'])==45 and len(proof['gatt'])==12
    with (OUT/'audit-matrix.json').open('x') as f:json.dump(result,f,indent=2,ensure_ascii=False)
    report=['# Пересчёт фундамента на последовательной модели — проход 1',
      '', '**Дата:** 17 октября 2026, Europe/Belgrade. **Метки:** все новые наблюдения ниже `[статически]`; камера не подключалась. Статус строки относится к выводу старого аудита после исправления входа, а не к готовности функции на камере.',
      '', '[статически] Приоритет 0: заново декодированы три секции в `derived/trusted/`. Это канонический программный вход по директиве, не RAM-дамп и не аппаратный эталон. SHA и source offsets — [манифест](../derived/trusted/MANIFEST.json). Полные байты, смещения и 52 листинга — [новый пересчёт](../evidence/directive-p0/revalidation-v3/revalidation.json), [дизассемблер](../evidence/directive-p0/revalidation-v3/disassembly.txt).',
      '', '[статически] В §3 аудита 16 октября перечислены **18**, не 16 результатов: учтены все. Аудит 15 октября разбит на **41 верхнеуровневый пункт**; вложенные пояснения рассматриваются с родительским пунктом. Проверка здесь — влияние decoder fix на их основания, а не повторное полное исследование каждой подсистемы.',
      '', '## Было / стало: аудит 16 октября', '', '| Пункт | Было | Стало | Статус | Доказательство в новом JSON |','|---|---|---|---|---|']
    for row in result['audit16']:
        report.append('| '+ ' | '.join([row['id'],row['before'],row['after'],row['status'], '`'+row['evidence']+'`'])+' |')
    report += ['', '## Было / стало: все пункты аудита 15 октября', '', '| Источник | Было | Стало | Статус | Доказательство в новом JSON |','|---|---|---|---|---|']
    for row in result['audit15']:
        before=row['before'].replace('|','/')
        report.append('| '+ ' | '.join([row['id']+' '+row['section'],before,row['after'],row['status'],'`'+row['evidence']+'`'])+' |')
    report += ['', '## Независимые структурные проверки', '',
      '[статически] [Форматные проверки](../evidence/directive-p0/format-oracles.json) нашли девять корректных RIFF/WAV, включая известный: границы всех chunks, block-align/byte-rate/frame-count, чтение стандартным `wave`. Шесть из девяти не проходят тот же parser в старом dump. Встроенных PNG-сигнатур в двух секциях не найдено; это ограниченный signature scan, не доказательство отсутствия всех изображений. Поиск RFC1950 CMF=0x78 не дал валидного полного zlib-потока до 2 MiB. Новый независимый формат с CRC/Adler пока не найден; дополнительные WAV относятся к тому же семейству.',
      '', '## Ресурсы и воспроизведение', '',
      '[статически] Запуски выполнены последовательно, сам процесс чередует ~40 ms работы/160 ms сна, sampled RSS ≤192 MiB, CPU ≤10 s/run, wall ≤90 s/run. Изменение nice запрещено sandbox: пониженный nice не заявляется. Ограничитель проверен положительным CPU-контролем и отрицательным RSS-контролем; [протоколы](../evidence/directive-p0/). Первые ошибки сборщика манифеста и обращения к недоказанной code cave сохранены как неуспешные запуски; финальные входы проверены отдельно. Ghidra/CBMC/TLC не запускались.',
      '', '```sh',
      'python3 open-firmware/tools/run_low_resource.py --record /tmp/m1-fresh-build-run.json open-firmware/tools/build_trusted.py',
      '# В существующем workspace не перезаписывать trusted; build на чистой копии.',
      'python3 open-firmware/tools/run_low_resource.py --record /tmp/m1-revalidate-run.json open-firmware/tools/revalidate_foundation.py --output /tmp/m1-revalidation-fresh',
      '```', '', '## Критика собственного вывода', '',
      '1. `[ГИПОТЕЗА]` Прошивка после аппаратной распаковки может отличаться от программной модели; WAV/хеши проверяют структуру и воспроизводимость, не физическое исполнение.',
      '2. `[статически]` 52 окна и aligned ARM-кандидаты не являются полным достижимым call graph; косвенные вызовы, Thumb и runtime NVRAM могут менять доступность функций. Отрицательные выводы ограничены методом с положительными контролями.',
      '3. `[статически]` Маркерные поля avcC/теги TIFF и наличие строк не определяют все режимы сенсора, реальную задержку USB, кнопки или радиоповедение. Hardware-dependent строки сознательно оставлены в статусе ТРЕБУЕТ ЖЕЛЕЗА.',
      '4. `[статически]` Часть аудита относится к неизменным исходникам клиентов/историческим медиа, а не LZSS. Их сохранение не подтверждает старые заявления о новом firmware-коде. Полные sensor/HTTP consumers здесь не восстановлены.', '']
    report_path=OPEN/'research/FOUNDATION_REVALIDATION_RU.md'
    with report_path.open('x') as f:f.write('\n'.join(report))
    print(json.dumps(dict(audit16=len(result['audit16']),audit15=len(result['audit15']),
        statuses={s:sum(r['status']==s for r in result['audit16']+result['audit15']) for s in (N,C,H)}),ensure_ascii=False))


if __name__=='__main__':main()
