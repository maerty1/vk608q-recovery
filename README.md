# Восстановление VIKYLIN VK608Q

Плата `80421_P REV1.2`, `PCB 101231330`. Память платы состоит из 1 ГиБ DDR3L и 128 МиБ GigaDevice GD5F1GQ5UEYIG. Дерево устройств U-Boot указывает на Molchip FY10 и Cortex-A7. Репозиторий содержит код анализа и воспроизводимый тест загрузки в QEMU. Образы NAND и оригинальные фотографии хранятся локально.

## Текущий результат

U-Boot стартует в QEMU со входа `0x81600100`, определяет NAND 128 МиБ и подтверждает CRC обеих копий окружения. Загрузчик читает `uImage` через UBIFS, затем сообщает `Verifying RSA ... failed`. Точка входа Linux `0x80008000` в этом проходе не достигнута. В RAM заголовок `uImage` проходит проверку CRC, данные ядра её не проходят. У отдельно восстановленного `uImage` обе проверки CRC успешны.

| Образ | SHA-256 |
| --- | --- |
| `uImage`, прочитанный U-Boot в RAM | `bf2cbcec6b9108454b83ab62bc5fb8c50a01ae17aa3ef953016aca0355b740c6` |
| Отдельно восстановленный `VK608Q_uImage_recovered` | `cf5f701de8bfd260dbadbc36285e25d75efa0bd7cf3000b8cce432a8fb30a5e0` |

Аппаратная проверка загрузки требует рабочей платы. Результат QEMU пока не устанавливает, почему проверка RSA завершается ошибкой.

```mermaid
flowchart LR
  A["Восстановленная копия U-Boot"] --> B["QEMU Cortex-A7"]
  N["Локальный образ NAND 128 МиБ"] --> M["Модель SPI NAND Molchip"]
  M --> B
  B --> E["Обе копии окружения прочитаны, CRC верны"]
  E --> U["uImage из UBIFS загружен в RAM"]
  U --> R["Проверка RSA завершилась ошибкой"]
  R -. "Переход не состоялся" .-> K["Точка входа Linux 0x80008000"]
```

## Повторить проверку

Проверено на macOS arm64 с QEMU 11.1.3, Homebrew QEMU и GLib, Apple Clang и Python 3. Положите в `outputs/` локальные файлы `VK608Q_BOOT_RECOVERED_4MiB.bin` и `VK608Q_RAW_NAND_RECOVERED_128MiB.bin` либо укажите их через `--boot-prefix` и `--nand`.

```sh
python3 work/qemu-uboot/run-nand-test.py --seconds 22 --trace
```

Вывод UART доступен в `work/qemu-uboot/nand-trial.uart`. В `nand-trial.log` записываются команды SPI, SHA-256 и оба CRC образа в RAM, а также факт достижения точки входа Linux. `--trace` дополнительно сохраняет трассу ARM.

Плагин обслуживает обращения U-Boot к SPI NAND и UART, используя образ только для чтения. Для файла без OOB он возвращает пустую служебную область и не моделирует физические ошибки ECC. Boot ROM и SPL пропущены при прямом входе в U-Boot. Драйверы остальной периферии Molchip и содержимое аппаратных регистров платы моделируются частично.

## Рабочие материалы

- `work/qemu-uboot/` содержит модель и сценарий запуска QEMU.
- Скрипты `work/` для коррекции ECC, восстановления ядра и сверки K9B2 опираются на локальные считывания и пакеты обновления. Их входные файлы и контрольные суммы указаны в исходниках.
- `work/nand-partition.dts` хранит разметку NAND. `work/snapshot-boot-995d0.dts` хранит извлечённое дерево устройств.

Справочные материалы по эмуляции и микросхеме. [QEMU TCG Plugins](https://www.qemu.org/docs/master/devel/tcg-plugins.html) · [GigaDevice GD5F1GQ5UE](https://download.gigadevice.com/Datasheet/DS-00888-GD5F1GQ5UExxG-Rev1.5.pdf)
