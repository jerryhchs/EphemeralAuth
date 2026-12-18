#import <Foundation/Foundation.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <stdint.h>
#import <string.h>

static void dump_main_image(void) {
    const struct mach_header_64 *mh = (const struct mach_header_64 *)_dyld_get_image_header(0);
    const char *imagePath = _dyld_get_image_name(0);
    if (!mh || !imagePath || mh->magic != MH_MAGIC_64) {
        return;
    }

    NSString *srcPath = [NSString stringWithUTF8String:imagePath];
    NSMutableData *fileData = [NSMutableData dataWithContentsOfFile:srcPath];
    if (!fileData || fileData.length < sizeof(struct mach_header_64)) {
        return;
    }

    struct mach_header_64 *diskMh = (struct mach_header_64 *)fileData.mutableBytes;
    if (diskMh->magic != MH_MAGIC_64) {
        return;
    }

    uint8_t *cursor = (uint8_t *)fileData.mutableBytes + sizeof(struct mach_header_64);
    uint8_t *end = (uint8_t *)fileData.mutableBytes + fileData.length;
    BOOL patched = NO;
    uint32_t dumpedOff = 0;
    uint32_t dumpedSize = 0;

    for (uint32_t i = 0; i < diskMh->ncmds; i++) {
        if (cursor + sizeof(struct load_command) > end) {
            break;
        }
        struct load_command *lc = (struct load_command *)cursor;
        if (lc->cmd == LC_ENCRYPTION_INFO_64) {
            struct encryption_info_command_64 *enc = (struct encryption_info_command_64 *)lc;
            if (enc->cryptid != 0 && (uint64_t)enc->cryptoff + enc->cryptsize <= fileData.length) {
                const uint8_t *memSrc = (const uint8_t *)mh + enc->cryptoff;
                uint8_t *diskDst = (uint8_t *)fileData.mutableBytes + enc->cryptoff;
                memcpy(diskDst, memSrc, enc->cryptsize);
                enc->cryptid = 0;
                patched = YES;
                dumpedOff = enc->cryptoff;
                dumpedSize = enc->cryptsize;
            }
            break;
        }
        cursor += lc->cmdsize;
    }

    NSFileManager *fm = [NSFileManager defaultManager];
    NSMutableArray<NSURL *> *targets = [NSMutableArray array];
    NSURL *groupURL = [fm containerURLForSecurityApplicationGroupIdentifier:@"group.hk.com.oup.oalecd8"];
    if (groupURL) {
        [targets addObject:groupURL];
    }
    NSURL *docsURL = [[fm URLsForDirectory:NSDocumentDirectory inDomains:NSUserDomainMask] firstObject];
    if (docsURL) {
        [targets addObject:docsURL];
    }

    NSString *logText = [NSString stringWithFormat:@"patched=%d off=%u size=%u total=%lu src=%@\n",
                         patched, dumpedOff, dumpedSize, (unsigned long)fileData.length, srcPath];

    for (NSURL *dir in targets) {
        NSURL *outBin = [dir URLByAppendingPathComponent:@"SearchInOALECD8_decrypted.bin"];
        NSURL *outLog = [dir URLByAppendingPathComponent:@"ExtDumper_log.txt"];
        [fileData writeToURL:outBin atomically:YES];
        [logText writeToURL:outLog atomically:YES encoding:NSUTF8StringEncoding error:nil];
    }
}

__attribute__((constructor))
static void init_ext_dumper(void) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.2 * NSEC_PER_SEC)),
                   dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0), ^{
        dump_main_image();
    });
}
