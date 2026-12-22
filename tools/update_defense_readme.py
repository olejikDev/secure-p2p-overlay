"""Add defense console instructions without replacing the existing README."""
from pathlib import Path

root = Path(__file__).resolve().parents[1]
path = root / "README.md"
text = path.read_text(encoding="utf-8-sig")
heading = "## Интерактивная консоль защиты"
if heading not in text:
    # Remove only the obsolete combined link to four documents the student deleted.
    names = ("docs/COURSEWORK_REPORT.docx", "docs/DEFENSE_SPEECH.md",
             "docs/REHEARSAL.md", "docs/PRESENTATION.md")
    text = "\n".join(line for line in text.split("\n")
                     if not (all(name in line for name in names)
                             and all(not (root / name).exists() for name in names)))
    text = text.rstrip() + """

## Интерактивная консоль защиты

Новый стенд из 15 узлов, новые ключи, управление входными данными и отказами.
Запуск из корня репозитория (Python 3.12, точные зависимости):

```powershell
py -3.12 -m pip install -r requirements.txt
py -3.12 tools/defense_console.py --output results/defense_console_windows --smoke
py -3.12 tools/defense_console.py --output results/defense_live_windows
```

После DEFENSE CONSOLE READY введите help. Для каждого запуска используйте новый каталог.
См. [техническое меню](DEFENSE_COMMANDS.md), [паспорт](PASSPORT.md),
[декларацию ИИ](AI-DECLARATION.md). Параметры k, R и длина маршрута меняются в экспериментальном режиме. Не публикуйте state/ и приватные ключи.
"""
    path.write_text(text, encoding="utf-8")
    print("README updated")
else:
    print("README already contains defense console section")

text = path.read_text(encoding="utf-8-sig")
text = text.replace("Пункты k, R и длина маршрута имеют явно\nуказанные ограничения.",
                    "Параметры k, R и длина маршрута меняются в экспериментальном режиме.")
extra = "## Экспериментальное меню параметров"
if extra not in text:
    text = text.rstrip() + """

## Экспериментальное меню параметров

```powershell
py -3.12 tools/defense_console.py --output results/defense_parameters_windows --parameters-smoke
py -3.12 tools/defense_console.py --output results/defense_live_parameters_windows --experimental-parameters
```

Команды set-k NODE K, set-r OWNER R и set-relays SOURCE COUNT меняют
реальные параметры выбранного узла. Базовые значения 3/3/2 сохраняются
без флага. Диапазоны и примеры: DEFENSE_COMMANDS.md, PASSPORT.md.
После обновления исходного кода повторите этап 9 с новым каталогом результатов.
"""
    path.write_text(text, encoding="utf-8")
    print("README parameter section updated")
