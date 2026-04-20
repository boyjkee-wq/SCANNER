## English

Go CLI tool for research-oriented crypto key and target matching workflows.
It can generate or validate BIP-39 mnemonics, derive keys across configured BIP-32 paths,
scan private-key bit ranges, and convert BTC / EVM / hash160 target lists into compact binary
hash160 databases.

The project is intended for legitimate security research, wallet recovery experiments, and
format/derivation auditing on data you own or are explicitly authorized to test.

### Supported Targets

- Bitcoin Legacy (`P2PKH`)
- Bitcoin SegWit (`P2SH`)
- Bitcoin Native SegWit (`Bech32`)
- EVM addresses (`0x` + 40 hex chars)
- Generic `hash160` targets
- Binary `.bin` target databases with raw 20-byte hash records

### Build

```powershell
go build -o scanner.exe .
```

### Test

```powershell
go test ./...
```

### Main Modes

`convert`

- accepts one or more `.txt` target lists through `-i`
- recognizes BTC addresses, EVM addresses with `0x`, and plain 40-char `hash160` lines
- writes a combined binary hash160 database through `-o`
- skips invalid lines when at least one valid target is present, and reports skipped-line diagnostics

`mnemonic`

- generates standard BIP-39 mnemonics
- validates an existing phrase with checksum verification through `-mnemonic`
- derives keys using paths from a `-pp` path-list file
- supports 128/160/192/224/256-bit entropy

`privkey`

- scans private keys by exact bit size, for example `-bits 71`
- scans bit ranges, for example `-bits 248-256`
- supports sequential and random scanning
- can expand each secp256k1 key into a 6-way endomorphism orbit with `-e`

### Common Commands

Convert target lists:

```powershell
.\scanner.exe -mode convert -i .\btc.txt,.\evm.txt,.\hash160.txt -o .\targets.bin
```

Scan a private-key bit range randomly:

```powershell
.\scanner.exe -mode privkey -bits 248-256 -R -e -i .\targets.bin
```

Derive one known mnemonic over paths:

```powershell
.\scanner.exe -mode mnemonic -mnemonic "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about" -pp .\pathlist_btc.txt -i .\targets.bin
```

### Input Format

Text target files accept mixed lines:

```text
# BTC
1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA
bc1qmxrw6qdh5g3ztfcwm0et5l8mvws4eva24kmp8m

# EVM
0x030821f53C79461511bCf64367eCc9D013060408

# generic hash160
00112233445566778899aabbccddeeff00112233
```

Rules:

- `0x` + 40 hex chars is treated as an EVM address.
- 40 hex chars without `0x` are treated as generic `hash160`.
- `.bin` input files are treated as raw 20-byte hash160 records.
- Empty lines and lines starting with `#` are ignored.

### Output

Matches are printed to the console and appended to `Found.txt` by default in scan modes.
Use `-o` to choose another output file. In preview mode without loaded targets, derived keys
are printed to the console but no empty match file is created.

`convert` prints a summary like:

```text
convert complete: lines=100 skipped=2 btc=40 evm=30 hash160=30 bytes=2000 output=targets.bin
```

### Repository Notes

Large generated databases and binaries are intentionally ignored:

- `hash160.bin`
- `*.bin`
- `scanner.exe`
- `Found.txt`

Build artifacts should be published separately from source code if needed.

## Русская версия

CLI-утилита на Go для перебора:

- BIP-39 mnemonic-фраз
- приватных ключей
- конвертации BTC / EVM / hash160 списков в бинарный `hash160 .bin`

Поддерживаются:

- BTC Legacy (`P2PKH`)
- BTC SegWit (`P2SH`)
- BTC Native SegWit (`Bech32`)
- EVM-адреса
- generic `hash160` targets

## Сборка

```powershell
go build -o scanner.exe .
```

## Основные режимы

`convert`:

- принимает один или несколько `.txt` списков через `-i`
- понимает BTC-адреса, EVM-адреса и plain `hash160`
- сохраняет общий бинарный `hash160` файл через `-o`

`mnemonic`:

- генерирует BIP-39 фразы
- либо проверяет одну фразу через `-mnemonic`
- использует derivation paths из файла `-pp`

`privkey`:

- перебирает приватные ключи по точной битности
- либо по диапазону битности
- умеет работать в последовательном и случайном режиме

## Флаги

```text
-mode             Режим: mnemonic | privkey | convert
-mnemonic         Готовая mnemonic-фраза для проверки
-passphrase       Passphrase для mnemonic
-bits             В mnemonic: entropy bits 128/160/192/224/256
                  В privkey: точная битность 71 или диапазон 248-256
-bits-start       Старый синтаксис начала диапазона для privkey
-bits-end         Старый синтаксис конца диапазона для privkey
-R                В privkey: случайные ключи внутри точной битности или диапазона
-e                Включить secp256k1 endomorphism 6-way orbit
-pp               Файл .txt с derivation paths
-i                Файл targets, либо список .txt файлов в convert mode через , или ;
-o                Файл результата: Found.txt по умолчанию в scan mode, .bin в convert mode
-t                Число потоков
-threads          То же, что и -t
-stats            Показывать live-статистику
-stats-interval   Интервал обновления статистики
```

## Логика `-bits`

В `mnemonic` режиме:

- `128` -> `12` слов
- `160` -> `15` слов
- `192` -> `18` слов
- `224` -> `21` слово
- `256` -> `24` слова

Если в `mnemonic` режиме `-bits` не указан, используется `128`.

В `privkey` режиме:

- `-bits 71` задаёт точную битность
- `-bits 248-256` задаёт диапазон битности
- старый синтаксис `-bits-start 248 -bits-end 256` тоже поддерживается
- если указан `-bits`, он имеет приоритет над `-bits-start/-bits-end`

## Логика `-R`

`-R` работает только в `privkey` режиме.

Без `-R`:

- ключи перебираются последовательно

С `-R`:

- ключи генерируются случайно внутри заданной точной битности или диапазона
- режим работает до остановки через `Ctrl+C`

Примеры:

```powershell
.\scanner.exe -mode privkey -bits 71 -R -i .\btc.txt
.\scanner.exe -mode privkey -bits 248-256 -R -i .\btc_hashes.bin
```

## Логика `convert`

`convert` не сканирует ключи. Этот режим нужен, чтобы прямо через `scanner.exe`
перегонять текстовые списки в бинарный `hash160 .bin`.

Что умеет:

- один входной `.txt`
- несколько входных `.txt` за один запуск
- BTC-адреса
- EVM-адреса с `0x`
- plain `hash160` строки по 40 hex-символов

Правила:

- входы передаются через `-i`
- несколько файлов можно перечислить через `,` или `;`
- выходной файл через `-o`
- `-o` в `convert` режиме должен быть `.bin`

Примеры:

```powershell
.\scanner.exe -mode convert -i .\btc.txt -o .\btc.bin
.\scanner.exe -mode convert -i .\evm.txt -o .\evm.bin
.\scanner.exe -mode convert -i .\btc.txt,.\evm.txt -o .\targets.bin
.\scanner.exe -mode convert -i ".\btc.txt;.\evm.txt;.\hash160.txt" -o .\all_hash160.bin
```

После завершения программа пишет итог по количеству строк и типов:

```text
convert complete: lines=... skipped=... btc=... evm=... hash160=... bytes=... output=...
```

## Логика `-e`

`-e` включает расширение каждого базового `secp256k1` ключа в 6 связанных вариантов:

- `base`
- `phi`
- `phi2`
- `neg-base`
- `neg-phi`
- `neg-phi2`

Что это значит на практике:

- без `-e` на один входной приватник проверяется только один pubkey
- с `-e` на один входной приватник проверяются сразу 6 эквивалентных вариантов орбиты
- это полезно для `privkey` и для ключей, производных из `mnemonic`
- `scanned` в статистике начинает считать фактическое число проверенных вариантов, а не только число базовых job

Если совпадение найдено через один из расширенных вариантов:

- в консоль и в `Found.txt` пишется поле `variant`
- в результат сохраняется точный приватник именно того варианта, который дал матч

Пример вывода совпадения:

```text
match found: type=EVM job=123
  variant: neg-phi
  evm: 0x...
  private key: ...
```

Когда стоит включать `-e`:

- если хочешь выжать больше проверок на один базовый приватник
- если база targets большая и имеет смысл расширять орбиту точки

Когда можно не включать:

- если нужен строго базовый проход без дополнительных производных вариантов
- если хочешь, чтобы один job соответствовал ровно одному проверенному ключу

## Формат файла `-i`

Программа понимает targets по простым правилам:

- `0x` + 40 hex-символов -> `evm`
- 40 hex-символов без `0x` -> `hash160`
- base58/bech32 строка -> `btc`
- `.bin` файл -> только `hash160`

То есть:

```text
0x030821f53C79461511bCf64367eCc9D013060408  -> EVM
00112233445566778899aabbccddeeff00112233    -> hash160
1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA            -> BTC
bc1qmxrw6qdh5g3ztfcwm0et5l8mvws4eva24kmp8m    -> BTC
```

### Текстовый `-i`

Обычный `.txt` может содержать смешанный набор:

```text
# btc
1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA
bc1qmxrw6qdh5g3ztfcwm0et5l8mvws4eva24kmp8m

# evm
0x030821f53C79461511bCf64367eCc9D013060408

# hash160
00112233445566778899aabbccddeeff00112233
```

Разрешены:

- пустые строки
- комментарии, начинающиеся с `#`

### Бинарный `.bin`

`.bin` трактуется только как набор `hash160`.

Формат:

- файл состоит из записей по `20` байт
- каждая запись это один raw `hash160`
- размер файла должен быть кратен `20`

Если ты подаёшь `.bin`, стартовый лог будет вида:

```text
targets: hash160=138296610
```

Без деления на `btc` и `evm`, потому что `.bin` считается общей 20-байтной target-базой.

## Как матчится `hash160`

`hash160` target используется как универсальный 20-байтный идентификатор:

- для BTC матчится против `pubkey hash` и `script hash`
- для EVM матчится против 20-байтного адреса

Это удобно для больших баз, где не хочется хранить длинные текстовые адреса.

## Файл `-pp`

В `mnemonic` режиме derivation paths берутся только из файла, переданного через `-pp`.

Пример:

```text
m/44'/0'/0'/0/0
m/44'/0'/0'/0/0-10
m/49'/0'/0'/0/0-10
m/84'/0'/0'/0/0-10
```

Разрешены:

- пустые строки
- комментарии, начинающиеся с `#`

## Found.txt и `-o`

При найденном совпадении:

- результат печатается в консоль
- результат дописывается в файл из `-o`

По умолчанию:

```text
Found.txt
```

Пример:

```powershell
.\scanner.exe -mode privkey -bits 248-256 -R -i .\btc_hashes.bin -o .\Found.txt
```

## Live-статистика

Во время работы показывается однострочная статистика:

```text
[stats] scanned: ... | matches: ... | speed: ... | elapsed: ... | privkey: ...
```

или:

```text
[stats] scanned: ... | matches: ... | speed: ... | elapsed: ... | mnemonic: ...
```

Строка обновляется каждые `-stats-interval`.

## Команды запуска

### Convert

Конвертировать один BTC-список:

```powershell
.\scanner.exe -mode convert -i .\btc.txt -o .\btc.bin
```

Конвертировать один EVM-список:

```powershell
.\scanner.exe -mode convert -i .\evm.txt -o .\evm.bin
```

Объединить несколько списков в один `.bin`:

```powershell
.\scanner.exe -mode convert -i ".\btc.txt;.\evm.txt" -o .\targets.bin
```

### Mnemonic

Проверить конкретную фразу:

```powershell
.\scanner.exe `
  -mode mnemonic `
  -mnemonic "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about" `
  -pp .\pathlist_btc.txt `
  -i .\btc.txt
```

Генерировать 12-словные фразы:

```powershell
.\scanner.exe -mode mnemonic -bits 128 -pp .\pathlist_btc.txt -i .\btc.txt
```

Генерировать 24-словные фразы:

```powershell
.\scanner.exe -mode mnemonic -bits 256 -pp .\pathlist_btc.txt -i .\btc_hashes.bin
```

### Privkey

Точная битность:

```powershell
.\scanner.exe -mode privkey -bits 71 -i .\btc.txt
```

Точная битность с endomorphism:

```powershell
.\scanner.exe -mode privkey -bits 71 -e -i .\btc.bin
```

Точная битность, случайный режим:

```powershell
.\scanner.exe -mode privkey -bits 71 -R -i .\btc_hash160.txt
```

Диапазон битности:

```powershell
.\scanner.exe -mode privkey -bits 248-256 -i .\evm.txt
```

Диапазон битности, случайный режим:

```powershell
.\scanner.exe -mode privkey -bits 248-256 -R -i .\btc_hashes.bin
```

Диапазон битности, случайный режим и endomorphism:

```powershell
.\scanner.exe -mode privkey -bits 248-256 -R -e -i .\evm.bin
```

Старый диапазонный синтаксис:

```powershell
.\scanner.exe -mode privkey -bits-start 248 -bits-end 256 -i .\btc.txt
```

## Примеры под разные targets

Обычный `txt` с BTC/EVM:

```powershell
.\scanner.exe -mode privkey -bits 248-256 -R -i .\btc.txt
.\scanner.exe -mode privkey -bits 248-256 -R -i .\evm.txt
```

Текстовый `hash160`:

```powershell
.\scanner.exe -mode privkey -bits 71 -i .\btc_hash160.txt
.\scanner.exe -mode privkey -bits 248-256 -R -i .\btc_hash160.txt
```

Бинарный `.bin`:

```powershell
.\scanner.exe -mode privkey -bits 71 -i .\hash160.bin
.\scanner.exe -mode privkey -bits 248-256 -i .\hash160.bin
.\scanner.exe -mode privkey -bits 248-256 -R -i .\hash160.bin
.\scanner.exe -mode privkey -bits 248-256 -R -e -t 2 -i .\hash160.bin
```

## Как подготовить `.bin`

Если у тебя уже есть текстовый файл с `hash160`, его можно перевести в бинарный `.bin`.

Исходный файл:

```text
00112233445566778899aabbccddeeff00112233
aabbccddeeff00112233445566778899aabbccdd
```

Конвертация через PowerShell:

```powershell
$out = [System.Collections.Generic.List[byte]]::new()
Get-Content .\btc_hash160.txt | ForEach-Object {
  $line = $_.Trim()
  if (-not $line -or $line.StartsWith('#')) { return }
  if ($line.Length -ne 40) { throw "Invalid hash160 line: $line" }
  [byte[]]$bytes = for ($i = 0; $i -lt $line.Length; $i += 2) {
    [Convert]::ToByte($line.Substring($i, 2), 16)
  }
  $out.AddRange($bytes)
}
[IO.File]::WriteAllBytes('.\btc_hashes.bin', $out.ToArray())
```

Проверить размер:

```powershell
Get-Item .\btc_hashes.bin | Select-Object Name,Length
```

Количество записей:

```powershell
$f = Get-Item .\btc_hashes.bin
"hashes: $($f.Length / 20)"
```

## Остановка

```text
Ctrl+C
```
