# Итоговая демонстрация и подготовка к вопросам


## Команда (PowerShell)

```powershell
py -3.12 scripts/stage10_defense.py --output results/stage10_windows
```

Сценарий проверяет исторический Windows-эксперимент по исходным файлам и сравнивает вычисленную медиану с таблицей записки. Затем запускает Star с 15 узлами и ждёт сходимости. Не прерывать работающий процесс. При появлении приглашения Stop an ACTIVE relay now преподаватель выбирает 1 или 2 и нажимает Enter — сразу, пока показанный туннель активен. Это остановка выбранного логического узла, а не имитация сообщения об отказе и не отключение сети компьютера. Новая отправка производится только после автоматического перестроения монитором. Ожидается STAGE 10 REHEARSAL OK.

```powershell
Get-Content results/stage10_windows/summary.json
py -3.12 scripts/verify_stage5_capture.py results/stage10_windows
```

Второй скрипт подтверждает формат и соответствие фактических TLS-records бинарным направлениям. Контрольная запись — USER0 (наблюдаемые внутренние TLS-records на реле), не нативный IP/TCP pcap. Для показа настоящего TCP-захвата открой сохранённые stage4_native_tls.pcap и stage5_native_relay.pcap в Wireshark. Не включай TLS keylog и не публикуй state/. Новые pcap отдельно проверены на отсутствие уникальных тестовых открытых маркеров, но это не универсальное доказательство стойкости TLS.

Другой вариант проверки по выбору преподавателя (новый каталог обязателен):
```powershell
py -3.12 scripts/stage10_defense.py --scheme ring --metric active_delivery_ms --observation 3 --output results/stage10_ring
```
Допустимые метрики: lookup_ms, active_delivery_ms, relay_recovery_ms, convergence_ms. Номер observation начинается с 1 и не превышает число измерений выбранной метрики/схемы. Не изменять или подгонять исходные результаты.

## Что показывать и что объяснять

| Действие | Где смотреть |
|---|---|
| Зафиксированный код | git log -1; manifest.json, code_version.base_git_commit |
| Неизвестная цель и посредник | lookup.json: initial_known=false, contacts_before, iterations, result |
| Хранитель отключён, запись ещё доступна | store.json: holders и ack_count; holder_failure.json: find_value |
| Повтор обработан только один раз | delivery.json: duplicate=true для того же message_id; receiver_history.json |
| Остановка и восстановление | operator_fault.json, failure.json: разные tunnel_id и маршруты; fsm.json: DEGRADED/ACTIVE |
| Трафик | captures/*/*/inner_tls.pcap; capture_verification.json; прежние native pcap |
| Случайно выбранное измерение | stage8_trace.json: observation_id, raw_file, статистика, published_windows; исходный CSV/JSON |

