# Матрица прослеживаемости требований (упрощённый уровень)

Обозначения: E1–E9 — этапы чек-листа. Для исходных доказательств Windows пути относительны корню проекта. Повторный запуск даёт новые данные, а не воспроизводит старые миллисекунды побитно.

| Требование / критерий | Реализация | Тест или независимая проверка | Первичные данные |
|---|---|---|---|
| E1: TCP, фрейм v1, размер, склейка/фрагментация, request ID, ошибки и лимиты | overlay/protocol.py, transport.py, node.py | tests/test_stage1.py, test_extended.py | results/stage1_simplified_tests.log, benchmark_windows.json |
| E2: стабильный NodeID, проверка ключа, XOR, k-buckets, LRU, bootstrap и refresh | overlay/identity.py, routing.py, discovery.py | tests/test_stage2.py | results/stage2_windows/; stage2_tests_windows.log |
| E2: неизвестный узел через посредника, отказ seed и кандидата | overlay/discovery.py | tests/test_stage2.py, verify_stage6_evidence.py | results/stage6_windows/{star,ring}/lookup.json, seed_failure.json, candidate_failure.json |
| E3: Ed25519, каноническая запись, TTL, sequence, rollback, републикация | overlay/records.py, storage.py, discovery.py | tests/test_stage3.py | results/stage3_windows/replication/, lifecycle/, summary.json |
| E3: R=3 и чтение после отказа хранителя | overlay/discovery.py, storage.py | tests/test_stage3.py; verify_stage6_evidence.py | results/stage6_windows/{star,ring}/store.json, holder_failure.json |
| E4: mTLS 1.3, привязка NodeID к сертификату, отсутствие fallback | overlay/pki.py, secure.py, discovery.py | tests/test_stage4.py, verify_stage4_capture.py | results/stage4_windows/; stage4_native_tls.pcap, stage4_native_tls_analysis.txt |
| E4: replay/подмена подписи, rollback и модификация канала | overlay/secure.py, records.py, storage.py | tests/test_stage4.py, scripts/stage4_demo.py | results/stage4_windows/security/ |
| E5: два различных реле, внутренний TLS, ACK, дедупликация, один активный туннель, восстановление | overlay/tunnel.py, secure.py | tests/test_stage5.py, verify_stage5_capture.py | results/stage5_windows/, stage5_native_run/, stage5_native_relay.pcap |
| E6: две bootstrap-схемы, N=15; невырожденность, сходимость, 30 неизвестных целей и 4 отказа | scripts/stage6_demo.py | tests/test_stage6.py, scripts/verify_stage6_evidence.py | results/stage6_windows/{star,ring}/configuration.json, convergence.json, routing_before.json, lookup.csv, *_failure.json |
| E7: сравнение ALPHA=1/3 на идентичном снимке, сохранение базового режима | scripts/stage7_demo.py, overlay/discovery.py | tests/test_stage7.py, verify_stage7_evidence.py | results/stage7_windows/comparison/summary.json; baseline regression |
| E8: ≥5 независимых холодных прогонов на схему, 30 поисков/сообщений на прогон, отказоустойчивость | scripts/stage8_demo.py, stage8_report.py | tests/test_stage8.py, scripts/stage8_report.py | results/stage8_windows/attempts.csv, analysis/report.html, analysis/summary.json и каталоги прогонов |
| E9-1, E9-3: чистый клон, установка, один запуск и машинный отчёт | scripts/stage9_check.py, requirements.txt | тесты всех этапов, verify_stage6_evidence.py | results/stage9_windows/tests.json, tests.log, pilot_verification.json, summary.json (создаётся на чистом клоне) |
| E9-2, E9-4: документация и трассировка | README.md, USERGUIDE.md, ARCHITECTURE.md, PROTOCOL.md, configs/, EXPERIMENT_STAGE8.md, TRACEABILITY.md | сверка документов с реализацией | этот комплект |
| E9-5, E9-6: записка, презентация, доклад | docs/COURSEWORK_REPORT.docx, docs/DEFENSE_SPEECH.md, docs/PRESENTATION.md, docs/REHEARSAL.md | проверка комплектности и фактическая репетиция | записка, презентация (экспорт отдельно), протокол репетиции после выполнения |

Тесты отрицательных случаев включены в общий машинный отчёт по идентификаторам тестов. При проверке pcap различайте пользовательский захват TLS records и нативный loopback IP/TCP pcap. Отсутствие известного маркера в наблюдаемом потоке — проверка конкретного захвата, не самостоятельное доказательство криптографической стойкости.
