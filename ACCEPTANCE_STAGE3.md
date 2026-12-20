# Самопроверка этапа 3 — упрощённый уровень

Контрольная проверка: Linux/Python 3.12.16; Windows и формальная отметка преподавателя ожидаются. Исходные ТЗ и чек-лист не изменены.

| ID | Реализация, проверка, данные | Статус |
|---|---|---|
| E3-1 | overlay/records.py, PROTOCOL.md, test_record_schema_and_signature, results/stage3_evidence/replication/record.json | Проверено |
| E3-2 | test_wrong_key_and_identity, test_bad_signature_and_changed_payload, test_size_address_and_schema_validation, test_expired_future_and_wrong_ttl, test_rollback_conflict_and_idempotence, test_store_rpc_rejects_bad_signature_and_rollback; negative_rpc.json | Проверено |
| E3-3 | overlay/storage.py + overlay/discovery.py, test_iterative_find_value_via_referral, test_get_selects_highest_version_and_remembers_it; store.json и lookup_before.json | Проверено |
| E3-4 | test_three_replicas_and_read_after_holder_stop, test_quorum_requires_three_selected_two_acks, test_store_network_quorum_two_of_three; oracle.json, store.json, holders_before/*.json | Проверено: три подтверждения в 15-узловом прогоне, реальный тест двух/одного подтверждения |
| E3-5 | test_three_replicas_and_read_after_holder_stop; lookup_after_failure.json | Проверено: после остановки одного хранителя не-хранитель получил запись по TCP |
| E3-6 | test_ttl_cleanup_and_rollback_after_restart, test_expired_future_and_wrong_ttl, test_get_selects_highest_version_and_remembers_it, test_conflicting_versions_not_used, test_sequence_persists | Проверено |
| E3-7 | test_periodic_republication_and_sequence, test_periodic_cleanup; lifecycle/lifecycle.json и события узлов | Проверено: ускоренный интервал 1 с, TTL 180 с и управляемое локальное время, минимум 2 ACK повторной публикации |
| E3-8 | Подписанные псевдонимы | Опционально, не требуется для упрощённого уровня |

В полном комплекте 42 успешных теста (24 предыдущих и 18 нового этапа). Тест time-based refresh предыдущего этапа проверен с предварительно согласованным ожиданием до 10 секунд, как в версии студента. Код взаимного TLS, туннели, прикладные сообщения и полная экспериментальная серия не реализованы; DHT-записи подписаны, но трафик открыт.

results/stage3_evidence/summary.json содержит фактические показатели пилота из 15 логических узлов и отдельной проверки обслуживания. Источник метрик — сырые JSON/CSV/JSONL из того же каталога. Ключи закрытого состояния исключены.


Самопроверка защищённого канала: [ACCEPTANCE_STAGE4.md](ACCEPTANCE_STAGE4.md).
