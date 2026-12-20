# Самопроверка этапа 1 — редакция 20.12.2026
| ID | Подтверждение | Статус |
|---|---|---|
| E1-1 | ARCHITECTURE.md, анализ аналогов, Git-коммит | Упрощённый уровень, N=15, k=3; согласование изменения уровня и Git-коммит ожидаются |
| E1-2 | overlay/, configs/, run_demo.py, test_configured_version_and_limit | Проверено |
| E1-3 | scripts/run_demo.py, results/node1.log и node2.log | Проверено |
| E1-4 | PROTOCOL.md, test_header | Проверено |
| E1-5 | test_100, test_split_and_glued | Проверено |
| E1-6 | test_oversize, test_payload_boundary, test_correlation, test_wrong_request_id_over_tcp, results/tests.log | Проверено |
| E1-7 | test_invalid, test_bad_connections, test_timeout_overload | Проверено |
| E1-8 | scripts/benchmark.py, results/benchmark.json, ARCHITECTURE.md | Проверено |

12 тестов и демонстрация v2 выполнены в Linux/Python 3.13.5. В репозитории есть журнал v2 для Windows: results/tests_windows.log (Ran 12 tests, OK), а также results/benchmark_windows.json (Python 3.12.3). После изменения проектного решения повторная проверка: 12 тестов на Linux/Python 3.12.16, results/stage1_simplified_tests.log. Исходный код и существующие журналы не изменены. Формальная отметка преподавателя не выставлена. Дата утверждения: __________; коммит: __________.

Самопроверка следующего этапа: [ACCEPTANCE_STAGE2.md](ACCEPTANCE_STAGE2.md).
