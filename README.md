# Ghidra iOS — локальный анализатор Mach-O

Независимый проект в стиле Ghidra для iPhone и iPad. Это первая версия анализатора, а не порт официальной Ghidra. Данные обрабатываются на устройстве. Минимальная версия приложения — iOS 16.

## Возможности

- Выбор Mach-O, IPA или ZIP через приложение «Файлы». Внутри архива можно выбрать исполняемый файл или `.dylib`, в том числе `UnityFramework`; файл в корне ZIP тоже поддерживается. Если подходящий файл один, он открывается автоматически.
- 64-битные little-endian Mach-O arm64 и arm64e; для FAT выбирается первый ARM64 slice.
- UUID, SHA-256 выбранного бинарника, размер и смещение slice, `__TEXT` image base, секции и признак шифрования.
- Функции из `LC_FUNCTION_STARTS`, при его отсутствии — границы по таблице символов. Если нет ни того ни другого, предлагается линейный просмотр секции. Последняя граница функции вычисляется по концу секции и может включать выравнивание или данные.
- Просмотр ARM64-инструкций через Capstone, поиск по именам и адресам, переход к статическому VA, RVA от `__TEXT` или file offset. На каждой строке показан file offset от начала файла, включая FAT-заголовок. Адреса не являются runtime VA: ASLR slide отдельно не учитывается.
- Символы из `LC_SYMTAB`, ASCII-строки из `__cstring` и hex-просмотр.
- Зашифрованные диапазоны не дизассемблируются. Секции строк, которые пересекают такой диапазон, пропускаются.

## Текущие ограничения

Это статический анализатор: декомпиляции в C, графа потока управления, анализа перекрёстных ссылок, отладчика, редактирования бинарника и интерпретации IL2CPP metadata в проекте пока нет. Строки ищутся только в `__cstring` и только ASCII. Списки ограничены 20 000 функциями, 12 000 символами и 5 000 строками; поиск на экране показывает до 2 000 совпадений. В IPA показываются до 4 096 кандидатов. Максимальный размер отдельного бинарника — 1 ГБ. На копирование и анализ крупной Unity-библиотеки нужны свободное место и время. Оригинальный файл не изменяется.

Функции без имён подписываются `sub_<VA>`; это автоматические метки. Имена из символов и границы не восстанавливают исходный код. Инструкция с непонятным Capstone кодом может показываться как данные.

## Сборка на Mac

Нужен Xcode 26 или новее с Swift 6.2. При первой сборке Swift Package Manager скачает зависимости. Открой `GhidraIOS.xcodeproj`, выбери target `GhidraIOS`, укажи свой Team и уникальный Bundle Identifier в Signing & Capabilities, выбери iPhone и запусти сборку.

Для неподписанной сборки устройства из командной строки:

```sh
xcodebuild -project GhidraIOS.xcodeproj -scheme GhidraIOS \
  -configuration Release -sdk iphoneos -destination 'generic/platform=iOS' \
  -derivedDataPath build CODE_SIGNING_ALLOWED=NO build
mkdir -p package/Payload
cp -R build/Build/Products/Release-iphoneos/GhidraIOS.app package/Payload/
cd package
zip -qry GhidraIOS-unsigned.ipa Payload
```

Полученный IPA не подписан. Для установки на устройство нужна подходящая подпись и используемый тобой способ установки IPA. Данные сертификата и профиля в репозитории хранить не нужно.

## Сборка через GitHub Actions

Workflow `.github/workflows/build.yml` запускается при push в `main` или вручную через **Actions → Build iOS → Run workflow**. Если job `ios` завершился успешно, в артефактах будет `GhidraIOS-unsigned` с неподписанным IPA. Отдельные jobs проверяют ядро на Ubuntu и импорт IPA с дизассемблированием на симуляторе iPhone. Результат симулятора не является проверкой на реальном устройстве.

## Проверка ядра отдельно

```sh
g++ -std=c++20 -Wall -Wextra -Wpedantic -Werror -O2 \
  GhidraIOS/MachO.cpp Tests/core_cli.cpp -o /tmp/ghidra-ios-core-test
python3 Tests/test_core.py /tmp/ghidra-ios-core-test
python3 Tests/verify_project.py
```

Эти проверки запускаются на Linux или macOS и не заменяют сборку Xcode или испытание на iPhone. `core_cli` также принимает путь к собственному Mach-O и печатает JSON:

```sh
/tmp/ghidra-ios-core-test /path/to/UnityFramework
```

## Зависимости

- [Capstone Swift package 0.1.3](https://github.com/Lakr233/libcapstone-spm), использует Capstone.
- [ZIPFoundation 0.9.21](https://github.com/weichsel/ZIPFoundation), импорт отдельных файлов из IPA.
- SwiftUI, Foundation и CryptoKit из iOS SDK.

Зависимости подтягиваются при сборке, а для анализа на iPhone сеть не нужна. Условия их лицензий находятся в соответствующих репозиториях.
