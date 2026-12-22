# Интерактивная проверка проекта комиссией

Рабочая консоль (отдельно от доклада и презентации). Поднимает новый стенд из 15 узлов с новыми ключами, использует настоящие RPC и TLS, не подставляет заранее сохранённые результаты. Старые этапы и их доказательства остаются без изменений.

## Запуск в PowerShell

Из корня проекта, где находятся main.py и requirements.txt:

```powershell
py -3.12 -m pip install -r requirements.txt
py -3.12 tools/defense_console.py --output results/defense_console_parameters_baseline_windows --smoke
Get-Content results/defense_console_windows/summary.json
py -3.12 tools/defense_console.py --output results/defense_parameters_windows --parameters-smoke
py -3.12 tools/defense_console.py --output results/defense_live_parameters_windows --experimental-parameters
```

Первый запуск проверяет базовые операции автоматически. Второй проверяет изменяемые параметры; требуется `DEFENSE PARAMETERS SMOKE OK`, status=passed, dependencies_exact=true и parameters_verified.json. Третий запуск интерактивный; дождитесь `DEFENSE CONSOLE READY` и приглашения `overlay>`. Каждый запуск требует нового имени каталога. Для Ring добавьте `--scheme ring`. Команды ниже вводятся именно после `overlay>`, а не в PowerShell. `help` — список, `quit` — выход с сохранением журналов. Не используйте `--diagnostic` для сдачи.

Имена узлов ниже — примеры. Используйте `nodes`, чтобы проверить доступность, NodeID, адрес, порт и вычисленный ключ записи. Выбирайте разные живые узлы; после отказов восстанавливайте их командой `restart nodeX` (тот же ключ и порт). Для независимого сценария можно запустить новый стенд. Не запускайте несколько тяжёлых стендов одновременно.

## Все 16 вариантов из памятки

| № | Команды в консоли | Что реально проверяется и ограничения |
|---|---|---|
| 1 | `store node5 180`, `find node2 node5`, затем `store node6 180`, `find node2 node6` | Новая подписанная запись с другим ключом. Результат STORE показывает key. FIND допускает и его 64 hex-символа вместо имени. Ключ связан с владельцем; произвольная запись под чужим ключом запрещена. |
| 2 | `send node2 node15 "уникальная фраза комиссии"`; `size node2 node15 4096`; аналогично 4097, 65535, 65536, 65537 | Текст не длиннее 4096 байт UTF-8. 4096 ASCII принимаются, большие отклоняются на прикладном уровне, прежде чем отправить кадр. MAX_FRAME_PAYLOAD=65536 — отдельный RPC-лимит. Проверки границы кадра: тесты этапа 1. |
| 3 | `unknown node2`; `lookup node2 node5`; `missing`; `lookup node2 ID_ИЗ_MISSING` | Выбранная цель, неизвестная изначально цель и отсутствующий NodeID. Имя преобразуется только в ID, адрес цели не передаётся алгоритму поиска. Смотрите success, iteration_count, termination, rpc_count. |
| 4 | `lookup node2 node5 1` / `lookup node2 node5 3` | ALPHA меняется для данного экспериментального поиска; базовый режим 3. Из-за обновления кэша последовательные вызовы не являются чистым сравнительным экспериментом; этап 7 использует одинаковый снимок. |
| 5 | `stop node5`; `timeout node2 2`; `lookup node2 node5`; `timeout node2 5`; `restart node5` | Новый исходящий RPC использует изменённый тайм-аут. Остановленный TCP-порт может отказать немедленно; не обязательно ждать заданное число секунд. |
| 6 | `set-k node3 2`; `buckets node3`; `referrals node2 node3 node5`; `set-k node3 4`; повторить referrals; `set-k node3 3` | Реальная смена размера bucket и лимита ответа выбранного узла (2..8). При уменьшении удаляются старейшие LRU-контакты; увеличение не создаёт контакты искусственно. Ответ содержит не более k контактов, может быть меньше. k должен быть согласован с преподавателем. |
| 7 | `set-r node5 2`; `store node5 180`; `holders node5`; `set-r node6 4`; `store node6 180`; `holders node6`; `find node2 node6` | R=1..min(8,k+1), строгая мажоритарная кворумная проверка: floor(R/2)+1 при выборе ровно R участников. При отсутствии достаточных кандидатов STORE не объявляется успешным. Для проверки используйте свежие ключи (разных владельцев), прежние копии не удаляются досрочно. |
| 8 | `store node5 180`; `holders node5`; `stop nodeA nodeB`; `find node2 node5`; `stop nodeC`; `find node2 node5` | A/B/C замените настоящими именами держателей. Для чтения выберите живой узел, не являющийся хранителем. Можно остановить сначала одного, потом второго, потом третьего; при одном оставшемся хранителе чтение зависит от достижимости. После остановки всех ожидается отсутствие доступной записи. |
| 9 | `send node2 node15 "первое сообщение"`; `route node2`; `failrelay node2 1 "после отказа"` или `failrelay node2 2 "после отказа"` | Выбор именно активного ретранслятора по индексу в route. При 3–4 ретрансляторах можно остановить промежуточного. Ожидается DEGRADED и новый маршрут заданной длины, без прямого fallback. |
| 10 | `stop node15`; `send node2 node15 "нет получателя"`; `restart node15`; `send node2 node15 "получатель вернулся"` | Нет успешного ACK при недоступном адресате; после возвращения снова возможна доставка. |
| 11 | `set-relays node2 3`; `send node2 node15 "три ретранслятора"`; `route node2`; `capture node2`; `set-relays node2 4`; повторить send/route/capture; `set-relays node2 2` | Реальное изменение числа ретрансляторов 2..4. Старый активный туннель закрывается при изменении, следующая отправка строит новый. Все участники различны, каждый hop и конечная TLS-сессия аутентифицированы. При нехватке доступных кандидатов — отказ, а не сокращение маршрута. |
| 12 | `send node2 node15 "проверка повтора"`; `replay node2`; `restart-replay node2` | Тот же прикладной message_id, новый туннель/новая TLS-сессия после перезапуска получателя, duplicate=true. Это повтор прикладного сообщения, а не идентичного TLS ciphertext; отдельные тесты RPC см. ниже. |
| 13 | `wrong-pin node2 node5 node6` | Подключение с ожиданием NodeID node5 к доступному узлу с другим подлинным сертификатом/ключом node6; ожидается отказ проверки pin. Поддельный NodeID с чужим ключом отклоняется также отдельным тестом привязки сертификата. |
| 14 | `stop node1`; `unknown node2`; `lookup node2 nodeX`; `restart node1` | Выключен seed node1; выбирается неизвестная цель среди живых участников. DHT работает без постоянного seed. |
| 15 | `store node5 120`; `find node2 node5`; `wait 125`; `find node2 node5`; `holders node5` | Минимальный допустимый TTL 120 с вместо штатных 180. Реальные часы, без ускорения; для команды store отключён авторепаблиш этой записи, чтобы увидеть истечение. Не повторяйте store до проверки. |
| 16 | `add node16 node2 0`; `nodes`; `buckets node16`; `lookup node16 node15` | Новая Ed25519-идентичность и стендовый сертификат, динамический порт, bootstrap от выбранного живого узла. Максимум 16 одновременно живых узлов в консоли. |

Команды set-k, set-r, set-relays доступны только с --experimental-parameters (или в --parameters-smoke). Обычный запуск сохраняет упрощённый профиль k=3, R=3, ALPHA=3, два ретранслятора. Изменяемые параметры относятся к выбранному узлу; они действуют в пределах текущего запуска. Не изменяют исторические результаты эксперимента. Для k требуется согласование преподавателя. При уменьшении k сначала установите R, совместимый с новым k (R ≤ k+1). После уменьшения k контакты восстанавливаются только естественными наблюдениями и refresh. В экспериментальном режиме узлы принимают до 8 корректно отсортированных и уникальных контактов от соседа, чтобы разные k могли взаимодействовать. В базовом режиме сохраняется ограничение 3.

После изменения кода необходимо повторить этап 9 в новом каталоге (старые результаты относятся к прежнему коммиту):
```powershell
py -3.12 scripts/stage9_check.py --output results/stage9_parameters_windows
```
Для повторного этапа 10 после коммита исходников и успешного нового этапа 9 укажите новый отчёт: `py -3.12 scripts/stage10_defense.py --stage9 results/stage9_parameters_windows/summary.json --output results/stage10_parameters_windows`. Старые отчёты не перезаписывать.


## Дополнительные проверки

- `store node5 120 127.0.0.1 9999` подписывает запись с выбранным адресом, но не меняет сокет сервера; для теста фактического адреса/порта используйте `ping node2 127.0.0.1 PORT NODEID`.
- `capture node2` после успешной доставки сохраняет наблюдавшиеся потоки внутреннего TLS всех ретрансляторов в pcap USER0 и проверяет отсутствие точной фразы. Выберите уникальную фразу от 8 байт, лучше 20 символов и более. Это не нативный захват TCP/IP и не доказательство абсолютной конфиденциальности. Вывод route показывает роли и порты через nodes.
- Нативный захват в другом окне PowerShell из корня проекта (Wireshark/Npcap установлен). Сначала определите loopback через `dumpcap -D` и порт выбранного активного ретранслятора из nodes/route. Подставьте реальный номер интерфейса и порт:
```powershell
& "C:\Program Files\Wireshark\dumpcap.exe" -D
& "C:\Program Files\Wireshark\dumpcap.exe" -i 9 -f "tcp and host 127.0.0.1 and port 8503" -F pcap -w results/defense_live_relay.pcap
```
  9 и 8503 здесь примеры, не фиксированные значения. Отправьте новую выбранную фразу в консоли; Ctrl+C в окне захвата. Разберите с настоящим портом:
```powershell
& "C:\Program Files\Wireshark\tshark.exe" -r results/defense_live_relay.pcap -d "tcp.port==8503,tls" -Y tls
```
- Отдельное окно PowerShell, проверки повторов RPC, проверки TLS и ограничения кадра:
```powershell
py -3.12 -m unittest tests.test_stage1 tests.test_extended -v
py -3.12 -m unittest tests.test_stage4.SecureTests.test_cross_session_replay_and_rewrapped_id tests.test_stage4.SecureTests.test_persistent_replay_ledger_after_restart tests.test_stage4.SecureTests.test_certificate_identity_substitution_and_wrong_claim -v
```

## Результаты и подготовка версии

Консоль сохраняет manifest.json, routing_before.json, initial_configuration.json, commands/NNN/result.json, события узлов и контрольные SHA-256. После quit — summary.json со статусом session_closed (не приёмка). Smoke — passed при полном успехе с точными зависимостями; diagnostic_passed означает несовпадение зависимостей или диагностический режим. В свежем клоне не переносите state/; каждый новый запуск генерирует ключи заново. Не публикуйте приватные ключи, TLS keylog, базы состояния. Исторические результаты этапов остаются в results/; интерактивная консоль читает живой стенд, а не эти результаты.

После успешной Windows-проверки добавьте только необходимые файлы, проверьте git diff --cached, сделайте коммит, tag и push. В PowerShell:

```powershell
git tag -a defense-v1 -m "Defense snapshot"
git push origin main
git push origin defense-v1
git rev-parse "defense-v1^{commit}"
git describe --tags --exact-match HEAD
```

Если tag уже существует, не перезаписывайте его молча; выберите новую согласованную метку. Перед защитой из соседнего каталога клонируйте именно tag, установите зависимости в новом окружении и запустите консоль:
```powershell
git clone --branch defense-v1 --single-branch https://github.com/olejikDev/secure-p2p-overlay.git overlay_defense_clean
cd overlay_defense_clean
py -3.12 -m venv .venv
& ".\.venv\Scripts\python.exe" -m pip install -r requirements.txt
& ".\.venv\Scripts\python.exe" tools/defense_console.py --output results/defense_live_fresh --experimental-parameters
```
