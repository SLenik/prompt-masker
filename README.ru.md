# prompt-masker

[English](README.md) | Русский

Маскирование секретов в запросах ИИ-агента перед отправкой в облачную модель.

`prompt-masker` читает базу KeePass `.kdbx`, строит Bloom-фильтры для секретов и маскирует их вхождения в JSON-запросах. Перед Bloom-этапом запускается `flare-redact`, который закрывает email, IP, токены, API-ключи и другие PII.

## Требования

Node.js 20+.

## Установка

```bash
npm install -g prompt-masker
```

Или без глобальной установки:

```bash
npx prompt-masker --help
```

## Быстрый старт

### 1. Собрать `.bloom`

Режим `env` (по умолчанию) хранит соль в переменной окружения:

```bash
export BLOOM_SALT="replace-with-a-long-random-secret"
prompt-masker build --kdbx DATA/TestDatabase.kdbx --out DATA/TestDatabase.bloom --password 12341234
```

Windows `cmd.exe`:

```cmd
set BLOOM_SALT=replace-with-a-long-random-secret
prompt-masker build --kdbx DATA\TestDatabase.kdbx --out DATA\TestDatabase.bloom --password 12341234
```

Самодостаточный режим `embed` хранит соль внутри `.bloom`:

```bash
prompt-masker build --kdbx DATA/TestDatabase.kdbx --out DATA/TestDatabase.bloom --password 12341234 --salt-mode embed --salt "my-local-salt"
```

Если в режиме `embed` не указать `--salt`, соль генерируется случайно и записывается в файл.

### 2. Замаскировать JSON-запрос

```bash
prompt-masker sanitize --bloom DATA/TestDatabase.bloom --input request.json --out masked.json
```

В режиме `env` должна быть установлена та же переменная:

```bash
export BLOOM_SALT="replace-with-a-long-random-secret"
prompt-masker sanitize --bloom DATA/TestDatabase.bloom --input request.json --out masked.json
```

## Команды

```text
prompt-masker build [options]      Собрать .bloom из KeePass
prompt-masker sanitize [options]   Замаскировать JSON-запрос по .bloom
```

Пакет также устанавливает прямые алиасы:

```text
prompt-masker-build
prompt-masker-sanitize
```

### Параметры `build`

| Параметр | Описание |
| --- | --- |
| `--kdbx <path>` | База KeePass (обязательно) |
| `--out <path>` | Путь к `.bloom` (обязательно, расширение `.bloom`) |
| `--password <pwd>` | Мастер-пароль; иначе `KDBX_PASSWORD` |
| `--keyfile <path>` | Key file KeePass |
| `--salt-mode env\|embed` | Где хранить соль (по умолчанию `env`) |
| `--salt <value>` | `env`: имя переменной; `embed`: значение соли |
| `--min-length <n>` | Не включать секреты короче `n` (по умолчанию `4`) |
| `--error-rate <n>` | Вероятность ложного срабатывания Bloom (по умолчанию `1e-6`) |

Длины `min`/`max` для каждой категории вычисляются автоматически по фактическим секретам.

### Параметры `sanitize`

| Параметр | Описание |
| --- | --- |
| `--bloom <path>` | Файл `.bloom` (обязательно) |
| `--input <path>` | JSON-запрос; `-` читает stdin (обязательно) |
| `--out <path>` | Куда писать результат; по умолчанию stdout |
| `--mask <list>` | Категории для маскирования; по умолчанию все категории из `.bloom` |
| `--pretty` | Форматировать выходной JSON с отступами |

Поддерживаются формы `--mask passwords`, `--mask=passwords` и `--mask:passwords`.

## Динамические категории

Категории **не ограничены `logins` и `passwords`**. Любой ключ внутри объекта `filters` в `.bloom` является категорией:

```json
{
  "filters": {
    "projects": { "length": { "min": 15, "max": 15 }, "bitSize": 58, "hashCount": 21, "bits": "..." },
    "logins": { "length": { "min": 9, "max": 10 }, "bitSize": 58, "hashCount": 21, "bits": "..." }
  }
}
```

`prompt-masker sanitize` по умолчанию маскирует **все категории, найденные в файле**. Чтобы выбрать только часть:

```bash
prompt-masker sanitize --bloom custom.bloom --input request.json --mask projects
prompt-masker sanitize --bloom custom.bloom --input request.json --mask projects,logins
```

Если в `--mask` указана категория, которой нет в файле, команда завершится ошибкой и перечислит доступные категории.

Пользовательские категории можно собирать программно через `createFilterSpec`:

```ts
import { createFilterSpec, sha256Hex, writeBloomFile } from 'prompt-masker';

const salt = 'my-local-salt';
await writeBloomFile('custom.bloom', {
  version: 1,
  createdAt: new Date().toISOString(),
  saltMode: 'embed',
  salt,
  saltFingerprint: sha256Hex(salt),
  filters: {
    projects: createFilterSpec(['ProjectNebula42'], salt),
  },
});
```

`buildBloomFile` тоже универсален — можно передавать любые ключи категорий:

```ts
import { buildBloomFile } from 'prompt-masker';

const file = buildBloomFile(
  { projects: ['ProjectNebula42'] },
  { saltMode: 'embed', salt: 'my-local-salt' },
);
```

## Формат `.bloom`

```json
{
  "version": 1,
  "createdAt": "2026-12-13T00:00:00.000Z",
  "saltMode": "env",
  "salt": "BLOOM_SALT",
  "saltFingerprint": "sha256-от-значения-соли",
  "filters": {
    "logins": {
      "length": { "min": 9, "max": 10 },
      "bitSize": 58,
      "hashCount": 21,
      "bits": "base64...",
      "seed": 78187493520
    },
    "passwords": {
      "length": { "min": 8, "max": 11 },
      "bitSize": 58,
      "hashCount": 21,
      "bits": "base64...",
      "seed": 78187493520
    }
  }
}
```

- `saltMode: "env"` — `salt` содержит **имя переменной окружения**, а `saltFingerprint` — SHA-256 от её значения.
- `saltMode: "embed"` — `salt` содержит само значение соли.
- `saltFingerprint` нужен, чтобы при неверной переменной окружения команда падала, а не пропускала секреты молча.
- В файле нет логинов, паролей и их частей — только метаданные и биты фильтров.

## Как работает маскирование

1. **`flare-redact`** запускается первым с `preset: 'gdpr'`: детекторы по значениям закрывают email, IP, карты, JWT, IBAN, телефоны, API-ключи и чувствительные ключи объектов.
2. **Внутренний Bloom-санитайзер** ищет точные вхождения известных секретов:
   - HMAC-SHA256 с солью;
   - Bloom-фильтр, выбранный по текущей длине окна;
   - скользящее окно по границам UTF-8;
   - самое длинное совпадение, пересечения объединяются;
   - дополнительно проверяется совпадение с самой солью.

Плейсхолдер: первый символ + `***` + последний символ. Например, `password` → `p***d`.

Длины в `.bloom` и в скользящем окне считаются в Unicode-символах (code points), поэтому кириллица и эмодзи не разрезаются.

## Безопасность

- **`env` безопаснее `embed`.** В `embed` соль лежит рядом с фильтром, поэтому возможен офлайн-перебор слабых секретов. Для реального использования выбирайте `env` с длинной случайной солью.
- **Плейсхолдер намеренно раскрывает первый и последний символ** секрета. Чтобы это изменить, отредактируйте `makePlaceholder` в `src/sanitize-request/placeholder.ts`.
- **Короткие секреты пропускаются** при сборке (`--min-length`, по умолчанию `4`). Слишком короткие логины могут маскировать обычные слова.
- **Ложные срабатывания Bloom возможны** по устройству структуры. Ложных отрицаний для добавленных секретов быть не должно.
- **`flare-redact` работает best-effort.** Он ловит известные PII и форматы секретов, но не заменяет KeePass Bloom-этап для произвольных известных логинов и паролей.
- **Fail closed:** неверная соль, повреждённый `.bloom`, отсутствующая категория или невалидный JSON приводят к ошибке; немаскированный JSON не записывается.
- **Маскируются только строковые значения JSON, ключи сохраняются**, чтобы не ломать схему запроса.
- `DATA/`, `*.kdbx`, `*.bloom` и `.qwen/tmp/` исключены из git.

## Программный API

```ts
import {
  buildBloomFile,
  createFilterSpec,
  createLoadedFilters,
  readBloomFile,
  readKdbxSecrets,
  resolveCategories,
  redactJson,
  resolveSalt,
  sanitizeJson,
  writeBloomFile,
} from 'prompt-masker';

const secrets = await readKdbxSecrets('db.kdbx', 'master-password');
const file = buildBloomFile(secrets, { saltMode: 'embed', salt: 'my-salt' });
await writeBloomFile('db.bloom', file);

const loaded = await readBloomFile('db.bloom');
const filters = createLoadedFilters(loaded, resolveCategories(loaded));
const result = sanitizeJson(redactJson(request), {
  filters,
  salt: resolveSalt(loaded),
});
```

Также доступны подпути:

```ts
import { buildBloomFile } from 'prompt-masker/build-bloom';
import { sanitizeJson } from 'prompt-masker/sanitize-request';
```

## Замена редакора

Внутренний санитайзер не зависит от `flare-redact`. Вся интеграция вынесена в:

```text
src/sanitize-request/redact-adapter.ts
```

Замените `redactJson` на другую библиотеку или свой модуль — остальной код и тесты внутреннего санитайзера менять не нужно.

## Тесты

```bash
npm run typecheck
npm test
npm run build
```

- Unit-тесты покрывают HMAC, UTF-8, обход JSON, формат `.bloom`, сборку фильтров, KeePass, плейсхолдеры, скользящее окно, JSON-санитайзер и разбор аргументов.
- Интеграционные тесты собирают `.bloom` из `DATA/TestDatabase.kdbx` (пароль `12341234`), запускают CLI, проверяют отсутствие секретов, `--mask`, режим `env`, пользовательские категории и fail-closed.
- Если `DATA/TestDatabase.kdbx` отсутствует, тесты с этой базой пропускаются; остальные работают.

## Структура пакета

```text
src/
  bin.ts                # единый CLI prompt-masker
  index.ts              # библиотечный API
  build-bloom/          # команда build: kdbx -> .bloom
  sanitize-request/     # команда sanitize: JSON -> маскированный JSON
  shared/               # формат .bloom, HMAC, UTF-8, JSON
test/
  build-bloom/
  sanitize-request/
  shared/
  integration/
```

## Возможные проблемы

- `npm install` может сообщить, что postinstall-скрипт `esbuild` заблокирован. В текущей конфигурации `tsx` при этом работает; если `npm test` не запускается, разрешите скрипт через `npm install-scripts approve esbuild` или запускайте собранный код.
- Для KeePass-баз с Argon2 может потребоваться реализация Argon2 для `kdbxweb` (`CryptoEngine.setArgon2Impl`). Тестовая база читается без дополнительных настроек.

## Лицензия

MIT. См. [LICENSE](LICENSE).
