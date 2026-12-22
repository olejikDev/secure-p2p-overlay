# Руководство пользователя — итоговый комплект

Текущий порядок: выполнить свежий запуск по README.md; для всех сетевых рабочих команд используйте конфигурации с TLS и отдельным состоянием. Для повторного эксперимента этапа 8 см. EXPERIMENT_STAGE8.md. Для нового запуска укажите новый каталог. Старые разделы ниже относятся к соответствующим этапам и не задают актуальное число тестов.

## История проектных редакций

# Руководство пользователя — этапы 1–4

Требуется Python 3.12+ с OpenSSL и поддержкой TLS 1.3; используется cryptography из requirements.txt. Команды выполнять в корне проекта, в PyCharm Terminal или PowerShell. Если интерпретатор вызывается через python, заменить py на python.

## Автоматический контроль этапа 4

```powershell
py -m pip install -r requirements.txt
cmd /c "py -m unittest discover -v 2>&1" | Tee-Object results/stage4_tests_windows.log
py scripts/stage4_demo.py --output results/stage4_windows
```

Ожидается 56 тестов, OK и STAGE 4 PILOT OK. Независимая сверка захвата: py scripts/verify_stage4_capture.py results/stage4_windows. Новый запуск — новый каталог (--output results/stage4_windows_2). Состояние/ключи создаются только внутри state/, которое игнорируется Git. В summary.json отражены фактические показатели; secure_dht/ — сертификаты, конфигурация, маршруты, STORE, чтение до/после отказа и журналы узлов. security/ — отрицательные сценарии и события, capture/tls_wire.pcap (USER0), два бинарных направления, метаданные захвата, проверка отсутствия открытых полей. Закрытых ключей и TLS traffic secrets в результатах нет.

## Ручной запуск настоящих процессов по TLS 1.3

При остановленных узлах:

```powershell
py scripts/stage4_setup.py
```

Скрипт один раз создаёт офлайн CA, независимые долговременные Ed25519-ключи, подписанные сертификаты и конфиги с pinned NodeID. Повторный запуск сохраняет identity, переиздаёт сертификаты. CA private key хранится в state/stage4_manual/authority/ca.key; рабочие узлы имеют только свой приватный ключ, сертификат и публичный ca.crt. Не копируйте приватный ключ CA на рабочие узлы и не коммитьте state/.

Откройте четыре разных терминала и запускайте по порядку:

```powershell
py main.py state/stage4_manual/node1.json dht-serve
py main.py state/stage4_manual/node2.json dht-serve
py main.py state/stage4_manual/node3.json dht-serve
py main.py state/stage4_manual/node4.json dht-serve
```

Порты 8301–8305 должны быть свободны. У первых узлов первоначальный STORE может иметь меньше трёх выбранных реплик; автоматическое переопубликование раз в 60 с повторяет попытку. Для явного STORE на активной сети можно запустить пятый узел один раз:

```powershell
py main.py state/stage4_manual/node5.json dht-publish
```

Команда выводит NodeID, запись и результат репликации, затем завершает процесс; сама запись остаётся до TTL. Для поиска другого узла (при остановленном node5):

```powershell
py main.py state/stage4_manual/node5.json dht-lookup --target NODE_ID
py main.py state/stage4_manual/node5.json dht-get --target NODE_ID
py main.py state/stage4_manual/node5.json dht-state
```

Подставить 64-символьный NodeID работающего узла. dht-get вычисляет ключ подписанной записи; dht-lookup ищет контакт; dht-state выводит состояние. Не запускать одновременно команды с одним портом/state_dir. Ctrl+C останавливает выбранный процесс. node1_lookup.json использует тот же порт и состояние node1, но знает pinned bootstrap node2.

## Нативный контрольный pcap на Windows (если установлен Wireshark/Npcap)

Автоматический пилот уже создаёт файл tls_wire.pcap с фактическими TLS record bytes, наблюдаемыми прокси, linktype USER0. Это не захват сетевого интерфейса и в нём нет Ethernet/IP/TCP-заголовков. Нативный pcap дополнительно получается через dumpcap (Wireshark, Npcap loopback):
1. В первом терминале:
```powershell
& "C:\Program Files\Wireshark\dumpcap.exe" -D
```
Выберите номер интерфейса Npcap Loopback Adapter/Adapter for loopback traffic capture.
2. Запустите захват, заменив INTERFACE на номер, например 5:
```powershell
& "C:\Program Files\Wireshark\dumpcap.exe" -i INTERFACE -f "tcp and host 127.0.0.1 and port 8399" -F pcap -w results/stage4_native_tls.pcap
```
3. В другом терминале выполните:
```powershell
py scripts/stage4_demo.py --output results/stage4_native_run --capture-port 8399
```
4. После STAGE 4 PILOT OK остановите dumpcap Ctrl+C. Откройте pcap в Wireshark, убедитесь в наличии TLS Application Data. Сравните с security/capture/plaintext_check.json и security/captured_record.json. Не включайте TLS key log, не передавайте приватные ключи. Для нового захвата используйте другое имя файла. Фильтр ограничивает контрольный TCP-порт, а не весь трафик устройства. Можно также использовать scripts/stage4_native_capture.ps1 при разрешённом запуске PowerShell-скриптов.

Если Wireshark/Npcap отсутствует, установка не является частью запуска проекта. Нативный файл нужно получить отдельно при наличии доступа к захвату сетевых пакетов; он не выдаётся за уже полученный USER0 pcap.

## Регрессия предыдущих этапов (исторические локальные тесты)

```powershell
py scripts/run_demo.py
py scripts/benchmark.py
py scripts/stage2_demo.py --output results/stage2_repeat
py scripts/stage3_demo.py --output results/stage3_repeat
```

Это прежние изолированные учебные сценарии loopback, они могут использовать открытый transport для проверки старых интерфейсов. Legacy serve/ping — только транспортная диагностика. Рабочий режим dht-* на этапе 4 всегда требует mutual TLS 1.3, корректный сертификат, pin для bootstrap; старые конфиги stages2/3 не являются защищёнными. Нет автоматического перехода на открытый TCP. Не используйте исторические сценарии для секретных сообщений.

## Ограничения

Этап 4 защищает межузловой канал. Этап 5 дополнительно защищает текст отдельной end-to-end TLS-сессией через два ретранслятора. CA учебного стенда контролируется оператором; это не публичная PKI и не центральный DHT-реестр. Не заявляется защита от скомпрометированного CA/ключа, неограниченного Sybil/Eclipse и глобального анализа трафика.

## Этап 5 — проверка и ручная отправка

Из корня проекта в терминале PyCharm:

```powershell
py -m unittest discover -v
py scripts/stage5_demo.py --output results/stage5_windows
py scripts/verify_stage5_capture.py results/stage5_windows
```

Ожидается 62 теста, STAGE 5 PILOT OK и STAGE 5 CAPTURES OK. При повторном прогоне используйте новое имя выходной папки (скрипт не перезаписывает доказательства). summary.json, delivery.json, failure.json, fsm.json, topology.json, receiver_history.json, events и captures — материалы для сдачи. История приёма в публичном JSON — хеши, не текст.

Нативный capture дополнительно: в PowerShell администратора перейдите в корень проекта (путь в кавычках), проверьте интерфейс `dumpcap -D`. Замените INTERFACE фактическим номером Npcap Loopback. Возьмите свободный диапазон портов тестового стенда:

```powershell
& "C:\Program Files\Wireshark\dumpcap.exe" -i INTERFACE -f "tcp and host 127.0.0.1 and portrange 8501-8515" -F pcap -w results/stage5_native_tls.pcap
```

В другом терминале:
```powershell
py scripts/stage5_demo.py --output results/stage5_native_run --base-port 8500
py scripts/verify_stage5_capture.py results/stage5_native_run
```

После завершения Ctrl+C в окне захвата. Чтобы выделить трафик первого реально остановленного ретранслятора, из failure.json извлеките номер порта; это его входящее защищённое соединение (outer TLS). Сопоставьте с USER0 capture внутри relay, который показывает inner TLS после снятия внешнего TLS:

```powershell
$relayPort = (Get-Content results/stage5_native_run/failure.json -Raw | ConvertFrom-Json).stopped_port
& "C:\Program Files\Wireshark\tshark.exe" -r results/stage5_native_tls.pcap -Y "tcp.port == $relayPort" -F pcap -w results/stage5_native_relay.pcap
& "C:\Program Files\Wireshark\capinfos.exe" results/stage5_native_relay.pcap
& "C:\Program Files\Wireshark\tshark.exe" -r results/stage5_native_relay.pcap -d "tcp.port==$relayPort,tls" -Y tls -T fields -e frame.number -e _ws.col.Protocol -e _ws.col.Info | Tee-Object results/stage5_native_relay_analysis.txt
```

Не включайте key log. Нативный pcap показывает внешние TLS-пакеты на интерфейсе; именно capture внутри ретранслятора и проверка его raw stream доказывают, что даже после снятия внешней оболочки остаются inner TLS records. Это проверка известных маркеров, не формальное криптографическое доказательство.

Ручной режим: `py scripts/stage4_setup.py --nodes 5` (или 15), сохранить выведенные NodeID; запустить node1–node4 каждый в отдельном терминале как `py main.py state/stage4_manual/nodeX.json dht-serve`. Не запускайте один конфиг дважды. Дать сети время вступления и refresh. В пятом терминале:
```powershell
py main.py state/stage4_manual/node5.json dht-chat --target NODEID_NODE1
```
Введите текст и Enter, результат содержит message_id, route, ACK, duration_ms. /quit корректно завершает отправителя; для одной отправки вместо dht-chat используйте dht-message --target NODEID --text "Привет". Остановка активного relay в отдельном терминале приводит к автоматическому перестроению, если остаётся ≥2 известных достижимых кандидатов (при 15 узлах надёжнее). История доступна командой `py main.py state/stage4_manual/node1.json dht-history` даже без запуска сервера. Вывод содержит локальный открытый текст, не публикуйте его и содержимое state/.

## Этап 6 — запуск Star и Ring

Распакуйте обновление поверх текущего проекта; файлы ACCEPTANCE_STAGE4/5 и исправленные ранее тесты не заменяются. Из корня проекта в PyCharm:

```powershell
cmd /c "py -m unittest discover -v > results/stage6_tests_windows.log 2>&1"
Get-Content results/stage6_tests_windows.log -Tail 6
py scripts/stage6_demo.py --output results/stage6_windows
py scripts/verify_stage6_evidence.py results/stage6_windows
```

Ожидается 67 тестов, две строки JSON (star, ring), STAGE 6 PILOT OK и STAGE 6 EVIDENCE OK. Проход может занять несколько минут на Windows. Предыдущий каталог результатов не перезаписывается; для повторного прогона используйте новое имя. Параметр --scheme star или --scheme ring позволяет отдельно диагностировать одну схему; отдельный проверяющий скрипт с тем же --scheme читает её артефакты.

В `results/stage6_windows` будут summary.csv/json, manifest.json, и каталоги star/ring: configuration.json, convergence_workload.json, convergence.json, nondegenerate.json, routing_before/after.json, control_workload.json, control_skipped.json, lookup.csv/json, подписанная запись store.json, FIND_VALUE baseline и четыре failure.json, события и публичные сертификаты. Для сдачи нужны именно новые результаты Windows; Linux-пилот включён как пример. Закрытые ключи, базы сообщений и replay-ledger в state/ не коммитятся. Wireshark для этого прогона не требуется; ранее зафиксированные PCAP этапов 4 и 5 сохраняются.

При ошибке не удаляйте каталог; пришлите traceback и соответствующий JSON. Отрицательные сетевые события при инъекции отказа ожидаются, но только завершение STAGE 6 PILOT OK и STAGE 6 EVIDENCE OK означает успешный проход.

## Этап 7 — сравнение ALPHA

Установите обновление поверх существующей папки проекта. Не заменяются ранее обновлённые ACCEPTANCE_STAGE4/5/6 и tests/test_stage1.py. Из корня проекта в PyCharm:

```powershell
cmd /c "py -m unittest discover -v > results/stage7_tests_windows.log 2>&1"
Get-Content results/stage7_tests_windows.log -Tail 6
py scripts/stage7_demo.py --output results/stage7_windows
py scripts/verify_stage7_evidence.py results/stage7_windows
```

Ожидается 72 теста, JSON сравнения и две строки регрессии, STAGE 7 PILOT OK и STAGE 7 EVIDENCE OK. Три последовательных защищённых стенда могут занимать несколько минут, команду не прерывать без необходимости. Если гипотеза не поддержана (hypothesis_supported=false), но пилот и проверка evidence прошли, эксперимент технически успешен: не нужно изменять данные или повторять его до желаемого результата. При повторном запуске используйте новое имя каталога. Регрессия сохраняет исходный ALPHA=3. Нативный PCAP повторно снимать не нужно. Для сдачи сохранить свежую Windows-сводку и verification, не коммитить state/, приватные ключи или SQLite.

## Этап 8. Серия измерений и отчёт

В терминале PyCharm (PowerShell из корня проекта):

```powershell
cmd /c "py -m unittest discover -v > results/stage8_tests_windows.log 2>&1"
Get-Content results/stage8_tests_windows.log -Tail 6
py scripts/stage8_demo.py --output results/stage8_windows
py scripts/stage8_report.py results/stage8_windows
```

Дождаться `STAGE 8 SERIES OK` и `STAGE 8 REPORT OK`; это десять настоящих пилотов с полной заведомо невырожденной DHT и отказами. В Windows серия может занять несколько минут или дольше. Папка вывода должна быть новой. При прерывании/ошибке посмотреть последний статус и журнал, затем при неизменной программе продолжить той же командой с `--resume`. Не удалять неуспешные попытки; они перечисляются в analysis/attempts.csv и отражаются в интерпретации. Изменение кода или конфигурации требует нового каталога серии.

```powershell
Get-Content results/stage8_windows/analysis/summary.json
Start-Process results/stage8_windows/analysis/report.html
```

Отчёт, statistics.csv, observations.csv, per_run.csv, attempts.csv и графики SVG сохраняются в analysis. Чтобы проверить, что отчёт строится из исходных JSON без исправления данных, повторить `py scripts/stage8_report.py results/stage8_windows`. Хэши сырых файлов проверяются при каждом запуске. Приватные ключи, закрытая история и SQLite остаются в state и не добавляются в Git. Публичные сертификаты и журналы входят в доказательства. Этап 8 не требует запуска Wireshark.
