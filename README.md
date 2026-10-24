# github-secrets

Один CLI для переноса секретов между локальными env-файлами и GitHub Actions.
Направление считается относительно локальной машины: `import` получает секреты
из GitHub, `upload` отправляет их в GitHub.

| Параметр | `import` | `upload` |
| --- | --- | --- |
| `-f PATH`, `--file PATH` | Файл для записи | Файл для чтения; можно повторять |
| `--files PATH ...` | — | Несколько файлов для чтения |
| `--repo owner/name` | Репозиторий GitHub | Репозиторий GitHub |
| Без указания файла | Запись в `.env` | Чтение `.env`, затем `.env.local` |

Репозиторий обе команды определяют через `gh repo view`, затем при необходимости
через URL `origin`. Явно указанные файлы заменяют список файлов по умолчанию.
При загрузке отсутствующие файлы пропускаются, а значения из последующих файлов
перезаписывают ранее отправленные значения с тем же именем.

```sh
github-secrets import
github-secrets upload

github-secrets import --file .env.local --repo owner/name
github-secrets upload --file .env.local --repo owner/name

github-secrets upload --files .env .env.local
github-secrets upload -f .env -f .env.local --dry-run
```

`import` получает секреты через временный workflow и pull request, затем удаляет
временные ресурсы. Перед заменой существующего env-файла запрашивается
подтверждение. Для намеренной замены без запроса используйте `--overwrite-file`.
Файл заменяется целиком, без объединения с прежними значениями.

Параметры workflow (`--base-branch`, `--workflow-file` и другие) относятся только
к `import`. `--dry-run` и `--fail-on-invalid` относятся к `upload`.

Для совместимости сохранены `import --output PATH` как синоним `--file` и
`upload PATH ...` как прежняя форма указания файлов. Позиционные файлы нельзя
смешивать с `--file` / `--files` в одном вызове.
