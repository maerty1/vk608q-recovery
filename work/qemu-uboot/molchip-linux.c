#include <glib.h>
#include <inttypes.h>
#include <qemu-plugin.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <zlib.h>

QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;

enum {
    PAGE = 2048,
    OOB = 128,
    PAGES = 65536,
    FLASH_BASE = 0x1f000000,
    SERIAL_BASE = 0x18300000,
    TIMER_BASE = 0x1a000000,
};

static struct qemu_plugin_register *regs[16], *cpsr;
static GByteArray *register_bytes;
static FILE *image, *uart;
static uint8_t controller[0x4000], uart_regs[0x100], features[256];
static uint8_t cache[PAGE + OOB];
static uint32_t page_number, serial_output, page_reads;
static unsigned opcodes[256];
static unsigned unmodeled_flash_reads;
static bool kernel_entered;
static char uart_suffix[32];
static unsigned kernel_spi_commands, kernel_spi_reads;

#ifdef QEMU_MODEL_VPPU
static uint32_t vppu_text, vppu_text_end, video_readreg, video_writereg;
static uint8_t vppu_regs[0x1000], vdma_regs[0x200], video_aux_regs[0x400], video_syscon[0x20];
static unsigned reset_polls;
static unsigned video_read_count, video_write_count;
#endif

static uint32_t load32(const uint8_t *source)
{
    uint32_t value;
    memcpy(&value, source, sizeof(value));
    return GUINT32_FROM_LE(value);
}

static void store32(uint8_t *target, uint32_t value)
{
    value = GUINT32_TO_LE(value);
    memcpy(target, &value, sizeof(value));
}

static uint32_t load_be32(const uint8_t *source)
{
    uint32_t value;
    memcpy(&value, source, sizeof(value));
    return GUINT32_FROM_BE(value);
}

static void flash_command(void)
{
    const uint32_t command = load32(controller + 0x10c);
    const unsigned opcode = command & 0xff;
    const unsigned first = (command >> 8) & 0xff;
    const unsigned second = (command >> 16) & 0xff;
    const unsigned third = command >> 24;
    uint8_t *buffer = controller + 0x1000;
    if (++opcodes[opcode] <= 3 || (kernel_entered && ++kernel_spi_commands <= 24)) {
        fprintf(stderr, "SPI %02x command=%08x config=%08x count=%08x extra=%08x\n",
                opcode, command, load32(controller + 0x100),
                load32(controller + 0x108), load32(controller + 0x110));
    }
    switch (opcode) {
    case 0xff:
        features[0xa0] = 0;
        features[0xb0] = 0x10;
        features[0xc0] = 0;
        break;
    case 0x9f:
        buffer[0] = 0xc8;
        buffer[1] = 0x51;
        buffer[2] = 0xc8;
        break;
    case 0x0f:
        buffer[0] = features[first];
        break;
    case 0x1f:
        features[first] = buffer[0];
        break;
    case 0x06:
        features[0xc0] |= 2;
        break;
    case 0x04:
        features[0xc0] &= (uint8_t)~2;
        break;
    case 0x13:
        page_number = (first << 16) | (second << 8) | third;
        memset(cache, 0xff, sizeof(cache));
        if (page_number < PAGES &&
            fseek(image, (long)page_number * PAGE, SEEK_SET) == 0 &&
            fread(cache, 1, PAGE, image) == PAGE) {
            ++page_reads;
        }
        break;
    case 0x03: case 0x0b: case 0x3b: case 0x6b: case 0xbb: case 0xeb:
    {
        unsigned column = ((first << 8) | second) & 0xfff;
        memset(buffer, 0xff, sizeof(cache));
        if (column < sizeof(cache)) {
            memcpy(buffer, cache + column, sizeof(cache) - column);
        }
        memcpy(controller + 0x0f00, cache + PAGE, OOB);
        break;
    }
    case 0x10: case 0xd8:
        /* The backing image is deliberately immutable. */
        features[0xc0] |= opcode == 0x10 ? 8 : 4;
        break;
    }
    store32(controller + 0x30, 0x20);
}

static void report_boot_image(void)
{
    GByteArray *buffer = g_byte_array_new();
    if (qemu_plugin_read_memory_vaddr(0x82000000, buffer, 64)) {
        const uint32_t magic = load_be32(buffer->data);
        const uint32_t length = load_be32(buffer->data + 12);
        if (magic == 0x27051956 && length <= 8 * 1024 * 1024 &&
            qemu_plugin_read_memory_vaddr(0x82000000, buffer, length + 64)) {
            char *hash = g_compute_checksum_for_data(G_CHECKSUM_SHA256, buffer->data, length + 64);
            uint8_t header[64];
            memcpy(header, buffer->data, sizeof(header));
            const uint32_t header_crc = load_be32(header + 4);
            const uint32_t data_crc = load_be32(header + 24);
            memset(header + 4, 0, 4);
            fprintf(stderr, "RAM uImage: length=%u sha256=%s header_crc=%s data_crc=%s\n",
                    length + 64, hash, crc32(0, header, sizeof(header)) == header_crc ? "ok" : "bad",
                    crc32(0, buffer->data + 64, length) == data_crc ? "ok" : "bad");
            g_free(hash);
        } else {
            fprintf(stderr, "RAM at bootm: magic=%08x length=%u\n", magic, length);
        }
    }
    g_byte_array_unref(buffer);
}

static void transmit(uint8_t byte)
{
    fputc(byte, uart);
    if (byte == '\n') fflush(uart);
    ++serial_output;
    memmove(uart_suffix, uart_suffix + 1, sizeof(uart_suffix) - 2);
    uart_suffix[sizeof(uart_suffix) - 2] = byte;
    const char verification[] = "Verifying RSA ... ";
    if (!memcmp(uart_suffix + sizeof(uart_suffix) - sizeof(verification),
                verification, sizeof(verification) - 1)) {
        report_boot_image();
    }
}

static uint32_t guest_physical_address(uint32_t address)
{
    uint64_t physical;
    if (kernel_entered && address >= 0xe8800000 &&
        qemu_plugin_translate_vaddr(address, &physical) && physical <= UINT32_MAX) {
        return physical;
    }
    return address;
}

#ifdef QEMU_MODEL_VPPU
static uint8_t *video_register(uint32_t address)
{
    if (address >= 0x30200000 && address <= 0x30200000 + sizeof(vppu_regs) - 4)
        return vppu_regs + address - 0x30200000;
    if (address >= 0x30300000 && address <= 0x30300000 + sizeof(vdma_regs) - 4)
        return vdma_regs + address - 0x30300000;
    if (address >= 0x30c00000 && address <= 0x30c00000 + sizeof(video_aux_regs) - 4)
        return video_aux_regs + address - 0x30c00000;
    if (address == 0x30000010) return video_syscon + 0x10;
    return NULL;
}

static void model_video_write(uint32_t address, uint8_t *reg, uint32_t value)
{
    if (++video_write_count <= 56)
        fprintf(stderr, "VPPU MMIO write %08x=%08x\n", address, value);
    if (address == 0x30200008 && (value & 0x300) == 0x300) {
        reset_polls = 2;
        store32(vppu_regs + 0x0c, 1);
        fprintf(stderr, "VPPU reset request: busy until the second status poll\n");
    }
    if (address == 0x30200118 || address == 0x30200a18) {
        uint8_t *status = reg - 8;
        store32(status, load32(status) & ~value);
    }
    if (address != 0x3020000c) store32(reg, value);
}

static uint32_t model_video_read(uint32_t address, uint8_t *reg)
{
    if (address == 0x3020000c && reset_polls && --reset_polls == 0) {
        store32(reg, 0);
        fprintf(stderr, "VPPU reset: status busy bit cleared\n");
    }
    const uint32_t value = load32(reg);
    if (++video_read_count <= 56)
        fprintf(stderr, "VPPU MMIO read  %08x=%08x\n", address, value);
    return value;
}
#endif

static void observe_mmio(unsigned cpu, qemu_plugin_meminfo_t info,
                         uint64_t address, void *instruction)
{
    (void)cpu;
    address = guest_physical_address(address);
#ifdef QEMU_MODEL_VPPU
    uint8_t *video_reg = video_register(address);
    if (vppu_text && video_reg && qemu_plugin_mem_is_store(info) && qemu_plugin_mem_size_shift(info) == 2) {
        model_video_write(address, video_reg, qemu_plugin_mem_get_value(info).data.u32);
        return;
    }
#endif
    if (!qemu_plugin_mem_is_store(info)) {
        if (address >= FLASH_BASE && address < FLASH_BASE + sizeof(controller) &&
            ++unmodeled_flash_reads <= 16) {
            fprintf(stderr, "Unhandled Flash read pc=%08" PRIxPTR " addr=%08" PRIx64 "\n",
                    (uintptr_t)instruction, address);
        }
        return;
    }
    if (address >= FLASH_BASE && address < FLASH_BASE + sizeof(controller)) {
        unsigned offset = address - FLASH_BASE;
        unsigned shift = qemu_plugin_mem_size_shift(info);
        qemu_plugin_mem_value value = qemu_plugin_mem_get_value(info);
        if (shift == 0) {
            controller[offset] = value.data.u8;
        } else if (shift == 2 && offset <= sizeof(controller) - 4) {
            store32(controller + offset, value.data.u32);
            if (offset == 0x104 && (value.data.u32 & 1)) {
                flash_command();
            }
        }
    } else if (address >= SERIAL_BASE && address < SERIAL_BASE + sizeof(uart_regs)) {
        unsigned offset = address - SERIAL_BASE;
        qemu_plugin_mem_value value = qemu_plugin_mem_get_value(info);
        uint8_t byte = qemu_plugin_mem_size_shift(info) == 0 ? value.data.u8 : value.data.u32;
        if (offset == 0 && !(uart_regs[0xc] & 0x80)) {
            transmit(byte);
        } else {
            uart_regs[offset] = byte;
        }
    }
}

static uint32_t get_register(struct qemu_plugin_register *reg)
{
    g_byte_array_set_size(register_bytes, 0);
    if (!qemu_plugin_read_register(reg, register_bytes) || register_bytes->len != 4) {
        fprintf(stderr, "Register read returned %u bytes\n", register_bytes->len);
        abort();
    }
    return load32(register_bytes->data);
}

static void set_register(unsigned index, uint32_t value)
{
    g_byte_array_set_size(register_bytes, 4);
    store32(register_bytes->data, value);
    if (!qemu_plugin_write_register(regs[index], register_bytes)) abort();
}

static bool condition_met(unsigned condition)
{
    if (condition == 14) return true;
    const uint32_t status = get_register(cpsr);
    const bool n = (status >> 31) & 1, z = (status >> 30) & 1;
    const bool c = (status >> 29) & 1, v = (status >> 28) & 1;
    bool positive;
    switch (condition >> 1) {
    case 0: positive = z; break;
    case 1: positive = c; break;
    case 2: positive = n; break;
    case 3: positive = v; break;
    case 4: positive = c && !z; break;
    case 5: positive = n == v; break;
    case 6: positive = !z && n == v; break;
    default: return false;
    }
    return positive != (bool)(condition & 1);
}

static void read_mmio(unsigned cpu, void *instruction)
{
    (void)cpu;
    const uint64_t encoded = (uintptr_t)instruction;
    const uint32_t word = encoded, pc = encoded >> 32;
    unsigned base_reg = (word >> 16) & 15, dst_reg = (word >> 12) & 15;
    uint32_t offset = word & 0xfff;
    if (word & (1u << 25)) {
        offset = get_register(regs[word & 15]) << ((word >> 7) & 31);
    }
    uint32_t base = get_register(regs[base_reg]);
    const uint32_t adjusted = (word & (1u << 23)) ? base + offset : base - offset;
    const bool preindexed = word & (1u << 24);
    const uint32_t address = guest_physical_address(preindexed ? adjusted : base);
    uint32_t value;
#ifdef QEMU_MODEL_VPPU
    uint8_t *video_reg = video_register(address);
    if (vppu_text && video_reg) {
        if (!condition_met(word >> 28)) return;
        value = model_video_read(address, video_reg);
    } else
#endif
    if (address >= FLASH_BASE && address <= FLASH_BASE + sizeof(controller) - 4) {
        value = load32(controller + address - FLASH_BASE);
        if (kernel_entered && (address == FLASH_BASE + 0x30 || address == FLASH_BASE + 0x1000)
            && kernel_spi_reads++ < 70) {
            fprintf(stderr, "Linux SPI load pc=%08x addr=%08x value=%08x\n", pc, address, value);
        }
    } else if (address >= SERIAL_BASE && address < SERIAL_BASE + sizeof(uart_regs)) {
        unsigned offset = address - SERIAL_BASE;
        value = offset == 0x14 ? 0x60 : uart_regs[offset];
    } else if (address == TIMER_BASE + 0x38) {
        value = 1;
    } else {
        return;
    }
    if (!condition_met(word >> 28)) return;
    if (word & (1u << 22)) value &= 0xff;
    set_register(dst_reg, value);
    if (!preindexed || (word & (1u << 21))) set_register(base_reg, adjusted);
    qemu_plugin_set_pc(pc + 4);
}

static void read_multiple(unsigned cpu, void *instruction)
{
    (void)cpu;
    const uint64_t encoded = (uintptr_t)instruction;
    const uint32_t word = encoded, pc = encoded >> 32;
    const unsigned base_reg = (word >> 16) & 15;
    const unsigned destinations = word & 0xffff;
    uint32_t base = get_register(regs[base_reg]);
    uint32_t address = guest_physical_address(base);
    const unsigned length = 4 * __builtin_popcount(destinations);
    if (address < FLASH_BASE || address > FLASH_BASE + sizeof(controller) - length ||
        !condition_met(word >> 28)) return;
    for (unsigned index = 0; index < 15; ++index) {
        if (!(destinations & (1u << index))) continue;
        set_register(index, load32(controller + address - FLASH_BASE));
        address += 4;
    }
    if (word & (1u << 21)) set_register(base_reg, base + length);
    qemu_plugin_set_pc(pc + 4);
}

static void copy_flash_buffer(unsigned cpu, void *opaque)
{
    (void)cpu;
    const bool fill = (uintptr_t)opaque != 0;
    if (!kernel_entered) return;
    const uint32_t destination = get_register(regs[0]);
    const uint32_t source = get_register(regs[1]);
    const uint32_t length = get_register(regs[2]);
    if (!length || length > sizeof(controller)) return;
    const uint32_t p_dst = guest_physical_address(destination);
    const uint32_t p_src = fill ? 0 : guest_physical_address(source);
    const bool dst_in_flash = p_dst >= FLASH_BASE + 0xf00 && p_dst <= FLASH_BASE + sizeof(controller) - length;
    const bool src_in_flash = p_src >= FLASH_BASE + 0xf00 && p_src <= FLASH_BASE + sizeof(controller) - length;
    if (!src_in_flash && !dst_in_flash) return;
    if (dst_in_flash && fill) {
        memset(controller + p_dst - FLASH_BASE, source & 0xff, length);
    } else if (dst_in_flash && src_in_flash) {
        memmove(controller + p_dst - FLASH_BASE, controller + p_src - FLASH_BASE, length);
    } else {
        GByteArray *data = g_byte_array_sized_new(length);
        bool success;
        if (src_in_flash) {
            g_byte_array_append(data, controller + p_src - FLASH_BASE, length);
            success = qemu_plugin_write_memory_vaddr(destination, data);
        } else {
            success = qemu_plugin_read_memory_vaddr(source, data, length);
            if (success) memcpy(controller + p_dst - FLASH_BASE, data->data, length);
        }
        g_byte_array_unref(data);
        if (!success) return;
    }
    qemu_plugin_set_pc(get_register(regs[14]));
}

static void kernel_entry(unsigned cpu, void *unused)
{
    (void)cpu;
    (void)unused;
    if (!kernel_entered) {
        fprintf(stderr, "QEMU executed the Linux entry point 0x80008000\n");
        kernel_entered = true;
    }
}

#ifdef QEMU_MODEL_VPPU
static uint32_t arm_branch_target(uint32_t pc, uint32_t opcode)
{
    if ((opcode & 0x0e000000) != 0x0a000000) return 0;
    return pc + 8 + ((int32_t)(opcode << 8) >> 6);
}

static void inspect_video_init(unsigned cpu, void *userdata)
{
    (void)cpu;
    const uint32_t module = get_register(regs[4]);
    GByteArray *data = g_byte_array_new();
    if (!qemu_plugin_read_memory_vaddr(module + 12, data, 5) || memcmp(data->data, "vppu", 5))
        goto done;
    if (userdata) {
        fprintf(stderr, "Native vppu module init returned %d\n", (int32_t)get_register(regs[0]));
        goto done;
    }
    if (!qemu_plugin_read_memory_vaddr(module + 0xe0, data, 12)) goto done;
    const uint32_t start = load32(data->data), length = load32(data->data + 8);
    if (start < 0xbf000000 || length < 0x10c30 || length > 0x80000 ||
        get_register(regs[0]) != start + 0xe0) goto done;
    vppu_text = start;
    vppu_text_end = start + length;
    if (qemu_plugin_read_memory_vaddr(start + 0x10bb8, data, 4))
        video_readreg = arm_branch_target(start + 0x10bb8, load32(data->data));
    if (qemu_plugin_read_memory_vaddr(start + 0x10c2c, data, 4))
        video_writereg = arm_branch_target(start + 0x10c2c, load32(data->data));
    fprintf(stderr, "VPPU module: text=%08x-%08x readreg=%08x writereg=%08x\n",
            start, vppu_text_end, video_readreg, video_writereg);
done:
    g_byte_array_unref(data);
}
#endif

static void translate(struct qemu_plugin_tb *tb, void *unused)
{
    (void)unused;
    for (size_t index = 0; index < qemu_plugin_tb_n_insns(tb); ++index) {
        struct qemu_plugin_insn *insn = qemu_plugin_tb_get_insn(tb, index);
        const uint64_t pc = qemu_plugin_insn_vaddr(insn);
        if (pc == 0x80008000) {
            qemu_plugin_register_vcpu_insn_exec_cb(insn, kernel_entry, QEMU_PLUGIN_CB_NO_REGS, NULL);
        }
        if (pc == 0xc0323480 || pc == 0xc0323b00) {
            qemu_plugin_register_vcpu_insn_exec_cb(insn, copy_flash_buffer, QEMU_PLUGIN_CB_RW_REGS,
                                                  (void *)(uintptr_t)(pc == 0xc0323b00));
        }
#ifdef QEMU_MODEL_VPPU
        if (pc == 0xc0197308 || pc == 0xc019730c) {
            qemu_plugin_register_vcpu_insn_exec_cb(insn, inspect_video_init, QEMU_PLUGIN_CB_R_REGS,
                                                  (void *)(uintptr_t)(pc == 0xc019730c));
        }
        const bool video_instruction = (vppu_text && pc >= vppu_text && pc < vppu_text_end) ||
            (video_readreg && pc >= video_readreg && pc < video_readreg + 32) ||
            (video_writereg && pc >= video_writereg && pc < video_writereg + 32) ||
            (pc >= 0xc03b99d4 && pc < 0xc03b9a80);
#else
        const bool video_instruction = false;
#endif
        if (!(video_instruction || (pc >= 0x81600100 && pc < 0x8167a000) ||
              (pc >= 0xbff57000 && pc < 0xbffd1000) ||
              (pc >= 0xc010e990 && pc < 0xc010e9e0) ||
              (pc >= 0xc0397774 && pc < 0xc0399000) ||
              (pc >= 0xc0410968 && pc < 0xc04128a8))) continue;
        qemu_plugin_register_vcpu_mem_cb(insn, observe_mmio, QEMU_PLUGIN_CB_NO_REGS,
                                        QEMU_PLUGIN_MEM_RW, (void *)(uintptr_t)pc);
        uint32_t word;
        if (qemu_plugin_insn_size(insn) != 4 ||
            qemu_plugin_insn_data(insn, &word, 4) != 4 || (word >> 28) == 15 ||
            ((word >> 16) & 15) == 15) continue;
        void *instruction = (void *)(uintptr_t)((pc << 32) | word);
        if (((word & 0x0e100000) == 0x04100000 ||
             (word & 0x0e100070) == 0x06100000) &&
            ((word >> 12) & 15) != 15 &&
            (((word >> 12) & 15) != ((word >> 16) & 15) ||
             (word & 0x01200000) == 0x01000000)) {
            qemu_plugin_register_vcpu_insn_exec_cb(insn, read_mmio, QEMU_PLUGIN_CB_RW_REGS,
                                                  instruction);
        } else if ((word & 0x0fd08000) == 0x08900000 &&
                   !(word & (1u << ((word >> 16) & 15)))) {
            qemu_plugin_register_vcpu_insn_exec_cb(insn, read_multiple, QEMU_PLUGIN_CB_RW_REGS,
                                                  instruction);
        }
    }
}

static void cpu_init(unsigned cpu, void *unused)
{
    (void)cpu;
    (void)unused;
    GArray *list = qemu_plugin_get_registers();
    register_bytes = g_byte_array_sized_new(4);
    for (unsigned i = 0; i < list->len; ++i) {
        qemu_plugin_reg_descriptor entry = g_array_index(list, qemu_plugin_reg_descriptor, i);
        int index;
        if (sscanf(entry.name, "r%d", &index) == 1 && index >= 0 && index < 16) {
            regs[index] = entry.handle;
        } else if (!strcmp(entry.name, "sp")) {
            regs[13] = entry.handle;
        } else if (!strcmp(entry.name, "lr")) {
            regs[14] = entry.handle;
        } else if (!strcmp(entry.name, "pc")) {
            regs[15] = entry.handle;
        } else if (!strcmp(entry.name, "cpsr")) {
            cpsr = entry.handle;
        }
    }
    g_array_free(list, TRUE);
    for (unsigned i = 0; i < 16; ++i) if (!regs[i]) abort();
    if (!cpsr) abort();
}

static void finish(void *unused)
{
    (void)unused;
    fprintf(stderr, "UART bytes: %u; NAND page reads: %u; entered Linux: %s\n",
            serial_output, page_reads, kernel_entered ? "yes" : "no");
    fclose(image);
    fclose(uart);
}

QEMU_PLUGIN_EXPORT int qemu_plugin_install(qemu_plugin_id_t id,
                                            const qemu_info_t *info,
                                            int argc, char **argv)
{
    if (!info->system_emulation || info->system.smp_vcpus != 1 || argc != 2 ||
        !g_str_has_prefix(argv[0], "nand=") || !g_str_has_prefix(argv[1], "uart=")) {
        fprintf(stderr, "Expected one CPU and plugin options nand=IMAGE,uart=LOG\n");
        return -1;
    }
    image = fopen(argv[0] + 5, "rb");
    uart = fopen(argv[1] + 5, "wb");
    if (!image || !uart) {
        perror("Opening NAND image or UART log");
        return -1;
    }
    memset(cache, 0xff, sizeof(cache));
    memset(controller + 0x0f00, 0xff, OOB);
    qemu_plugin_register_vcpu_init_cb(id, cpu_init, NULL);
    qemu_plugin_register_vcpu_tb_trans_cb(id, translate, NULL);
    qemu_plugin_register_atexit_cb(id, finish, NULL);
    return 0;
}
