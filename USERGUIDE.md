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
& "C:\Program Files\Wireshark\dumpcap.exe" -i INTERFACE -f "tcp and host 127.0.0.1 and port 8399" -P -w results/stage4_native_tls.pcap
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

Этап 4 защищает межузловой канал. Прикладная end-to-end сессия через ретрансляторы, туннели, восстановление маршрута и доставка текста ещё не реализованы. CA учебного стенда контролируется оператором; это не публичная PKI и не центральный DHT-реестр. Не заявляется защита от скомпрометированного CA/ключа, неограниченного Sybil/Eclipse и глобального анализа трафика.
