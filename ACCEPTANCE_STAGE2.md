# Самопроверка этапа 2 — упрощённый уровень

Дата контрольной проверки: 20.12.2026. Состояние: реализован поиск узлов, формальная отметка преподавателя не выставлена. ТЗ и чек-лист остаются исходными; для продвинутого масштаба обязательства не заявляются.

| ID | Код, тест, evidence | Статус |
|---|---|---|
| E2-1 | identity.py; test_persistent_identity_restart, test_damaged_identity_not_regenerated |  Проверено |
| E2-2 | routing.Contact; test_hash_vector_and_key_mismatch, test_reject_bad_sender_over_tcp, test_rpc_wrong_request_id_and_expected_identity | Проверено: проверка хэша и адреса, не TLS |
| E2-3 | routing.py; test_xor_and_dedup; star/routing_before.json, ring/routing_before.json | Проверено |
| E2-4 | RoutingTable.observe; test_full_bucket_live_lru_kept, test_full_bucket_dead_lru_replaced | Проверено |
| E2-5 | discovery.py, protocol.correlate; test_ping_find_node_multihop, test_rpc_wrong_request_id_and_expected_identity; events/*.jsonl | Проверено |
| E2-6 | DiscoveryNode.lookup_node; test_ping_find_node_multihop, test_failed_candidate_does_not_abort_lookup; lookup.json | Проверено |
| E2-7 | DiscoveryNode.join; test_pilot_after_seed_stop; after_seed_stop.json (Star и Ring, 15 узлов) | Проверено |
| E2-8 | scripts/stage2_demo.py; configuration.json, routing_before.json, routing_after.json, summary.csv | Проверено |
| E2-9 | Требование опциональное для продвинутого масштаба | Не применяется к выбранному уровню |

Сырые данные — results/stage2_evidence; тестовый отчёт — results/stage2_tests.log. Проверены 24 теста, из них 12 прежних и 12 новых; повторные тесты и Star/Ring запущены в Linux/Python 3.12.16. Для Windows требуется повтор по README.

Не заявляется выполнение этапов 3–10. Нет подписи DHT-записей, TLS или end-to-end защиты. Не заявляется выполнение полного критерия невырожденности и серии 30 поисков на конфигурацию (этап 6). В пилоте подтверждены 3 отсутствующие цели на каждую схему и поиск после остановки seed.

Дата утверждения преподавателем: __________. Git-коммит: __________.

Самопроверка следующего этапа: [ACCEPTANCE_STAGE3.md](ACCEPTANCE_STAGE3.md).
