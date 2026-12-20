# Самопроверка этапа 4 — упрощённый уровень

Контрольный прогон Linux/Python 3.12.16 и OpenSSL (точная версия — results/stage4_evidence/manifest.json). 

| ID | Реализация и подтверждение | Статус |
|---|---|---|
| E4-1 | ARCHITECTURE.md, модель угроз и ограничения | Подготовлено |
| E4-2 | overlay/pki.py, overlay/secure.py, test_mutual_tls13_and_bootstrap_pin, test_missing_pin_and_wrong_expected_nodeid, test_untrusted_certificate_and_missing_client_certificate, test_plaintext_and_tls12_rejected, test_certificate_identity_substitution_and_wrong_claim; сертификаты и события tls_handshake | Проверено: mutual TLS 1.3, доверенный CA, NodeID pin, без TLS 1.2/0-RTT |
| E4-3 | test_tls_wire_contains_no_dht_plaintext; security/capture/tls_wire.pcap, raw bytes, plaintext_check.json, verification.json; scripts/verify_stage4_capture.py; .gitignore | Проверено отсутствие известных открытых DHT-полей в фактических TLS records (USER0); нативный IP/TCP pcap отдельно при доступе к Wireshark/Npcap |
| E4-4 | test_ciphertext_tamper_rejected_by_tls, test_handshake_transcript_tamper_rejected, test_secure_header_message_id_modified | Проверено, без повторного прикладного действия |
| E4-5 | test_same_session_replay, test_cross_session_replay_and_rewrapped_id, test_persistent_replay_ledger_after_restart; secure_frame_rejected/replay_rejected в JSONL | Проверено: текущая/старая сессия, повтор message_id при свежем session_id, перезапуск |
| E4-6 | test_secure_dht_full_regression; secure_dht/store.json, find_before.json, find_after_failure.json и events | Проверено на 15 узлах: 3 реплики, защищённые PING/FIND_NODE/STORE/FIND_VALUE, чтение после отказа |
| E4-7 | test_bad_signature_and_rollback_over_tls, test_certificate_identity_substitution_and_wrong_claim, остальные negative tests | Проверено |
| E4-8 | Собственный AKE | Не требуется для упрощённого уровня |

Полный комплект — 56 тестов, из них 42 предыдущих и 14 новых. Захват USER0 произведён прокси из реальных TCP TLS records, без искусственных Ethernet/IP/TCP-заголовков и без session keys. Не является нативным pcap с интерфейса; инструкции Windows для него в USERGUIDE.md. Проверенный payload — DHT RPC, текст через ретрансляторы и независимая end-to-end сессия относятся к этапу 5. Итоговый pcap/графики этапа защиты и полный масштабный эксперимент ещё впереди.

Приватное состояние в state/ не коммитится. CA private key создаётся офлайн и не выдаётся рабочим узлам. TLS traffic secrets не логируются. Код этапов 1–3 оставлен для исторических loopback-тестов, не является открытым fallback работающего DHT.

## Результаты проверки Windows

- Все 56 автоматических тестов успешно пройдены.
- Демонстрация защищённой сети из 15 узлов успешно выполнена.
- Выполнен нативный захват сетевого трафика с использованием Wireshark и Npcap.
- Захвачено 215 пакетов, потери отсутствуют.
- Анализ подтвердил использование TLS 1.3 и наличие зашифрованных записей Application Data.

Материалы проверки:
- `results/stage4_native_tls.pcap`
- `results/stage4_native_tls_analysis.txt`
- `results/stage4_native_tls_info.txt`
- `results/stage4_tests_windows.log`