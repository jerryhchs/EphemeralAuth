#include <mach/mach.h>
#include <mach-o/dyld_images.h>
#include <mach-o/loader.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern kern_return_t mach_vm_read_overwrite(
    vm_map_t target_task,
    mach_vm_address_t address,
    mach_vm_size_t size,
    mach_vm_address_t data,
    mach_vm_size_t *outsize);

static int read_mem(task_t task, uint64_t addr, void *dst, size_t size) {
    uint8_t *out = (uint8_t *)dst;
    size_t done = 0;
    while (done < size) {
        size_t chunk = size - done;
        if (chunk > 4096) chunk = 4096;
        mach_vm_size_t outsize = 0;
        kern_return_t kr = mach_vm_read_overwrite(
            task,
            (mach_vm_address_t)(addr + done),
            (mach_vm_size_t)chunk,
            (mach_vm_address_t)(out + done),
            &outsize);
        if (kr != KERN_SUCCESS || outsize != chunk) {
            fprintf(stderr, "mach_vm_read_overwrite failed at 0x%llx (kr=%d, got=%llu/%zu)\n",
                    (unsigned long long)(addr + done), kr, (unsigned long long)outsize, chunk);
            return -1;
        }
        done += chunk;
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "Usage: %s <pid> <output_path>\n", argv[0]);
        return 1;
    }
    pid_t pid = (pid_t)atoi(argv[1]);
    const char *out_path = argv[2];

    task_t task = MACH_PORT_NULL;
    kern_return_t kr = task_for_pid(mach_task_self(), pid, &task);
    if (kr != KERN_SUCCESS) {
        fprintf(stderr, "task_for_pid(%d) failed: %d (%s)\n", pid, kr, mach_error_string(kr));
        return 2;
    }

    task_dyld_info_data_t dyld_info;
    mach_msg_type_number_t count = TASK_DYLD_INFO_COUNT;
    kr = task_info(task, TASK_DYLD_INFO, (task_info_t)&dyld_info, &count);
    if (kr != KERN_SUCCESS) {
        fprintf(stderr, "task_info(TASK_DYLD_INFO) failed: %d\n", kr);
        return 3;
    }

    struct dyld_all_image_infos all_infos;
    if (read_mem(task, dyld_info.all_image_info_addr, &all_infos, sizeof(all_infos)) != 0) {
        return 4;
    }
    if (all_infos.infoArrayCount == 0 || !all_infos.infoArray) {
        fprintf(stderr, "Empty dyld infoArray\n");
        return 5;
    }

    struct dyld_image_info main_img;
    if (read_mem(task, (uint64_t)all_infos.infoArray, &main_img, sizeof(main_img)) != 0) {
        return 6;
    }

    char img_path[1024] = {0};
    mach_vm_size_t path_read = 0;
    mach_vm_read_overwrite(
        task,
        (mach_vm_address_t)main_img.imageFilePath,
        sizeof(img_path) - 1,
        (mach_vm_address_t)img_path,
        &path_read);
    img_path[sizeof(img_path) - 1] = '\0';

    uint64_t load_addr = (uint64_t)main_img.imageLoadAddress;
    printf("Target PID=%d load_addr=0x%llx path=%s\n", pid, (unsigned long long)load_addr, img_path);

    FILE *fp = fopen(img_path, "rb");
    if (!fp) {
        perror("fopen disk binary");
        return 7;
    }
    fseek(fp, 0, SEEK_END);
    long fsize = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    uint8_t *buf = (uint8_t *)malloc((size_t)fsize);
    if (!buf || fread(buf, 1, (size_t)fsize, fp) != (size_t)fsize) {
        fprintf(stderr, "Failed reading disk binary\n");
        fclose(fp);
        free(buf);
        return 8;
    }
    fclose(fp);

    struct mach_header_64 *mh = (struct mach_header_64 *)buf;
    if (mh->magic != MH_MAGIC_64) {
        fprintf(stderr, "Unexpected magic: 0x%x (expected MH_MAGIC_64)\n", mh->magic);
        free(buf);
        return 9;
    }

    uint8_t *cursor = buf + sizeof(struct mach_header_64);
    uint8_t *end = buf + fsize;
    int patched = 0;
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        if (cursor + sizeof(struct load_command) > end) break;
        struct load_command *lc = (struct load_command *)cursor;
        if (lc->cmd == LC_ENCRYPTION_INFO_64) {
            struct encryption_info_command_64 *enc = (struct encryption_info_command_64 *)lc;
            printf("Found LC_ENCRYPTION_INFO_64: cryptoff=%u cryptsize=%u cryptid=%u\n",
                   enc->cryptoff, enc->cryptsize, enc->cryptid);
            if (enc->cryptid != 0 && (uint64_t)enc->cryptoff + enc->cryptsize <= (uint64_t)fsize) {
                if (read_mem(task, load_addr + enc->cryptoff, buf + enc->cryptoff, enc->cryptsize) != 0) {
                    free(buf);
                    return 10;
                }
                enc->cryptid = 0;
                patched = 1;
            }
            break;
        }
        cursor += lc->cmdsize;
    }

    FILE *out = fopen(out_path, "wb");
    if (!out || fwrite(buf, 1, (size_t)fsize, out) != (size_t)fsize) {
        perror("write output");
        if (out) fclose(out);
        free(buf);
        return 11;
    }
    fclose(out);
    free(buf);
    printf("SUCCESS patched=%d wrote=%ld bytes -> %s\n", patched, fsize, out_path);
    return 0;
}
