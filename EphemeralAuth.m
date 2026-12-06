#import <AuthenticationServices/AuthenticationServices.h>
#import <Foundation/Foundation.h>
#import <objc/runtime.h>

static BOOL (*orig_start)(ASWebAuthenticationSession *, SEL);
static void (*orig_setEphemeral)(ASWebAuthenticationSession *, SEL, BOOL);

static void hooked_setEphemeral(ASWebAuthenticationSession *self, SEL _cmd, BOOL value) {
    (void)value;
    orig_setEphemeral(self, _cmd, YES);
}

static BOOL hooked_prefersEphemeral(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
    return YES;
}

static BOOL hooked_start(ASWebAuthenticationSession *self, SEL _cmd) {
    if (orig_setEphemeral) {
        orig_setEphemeral(self, @selector(setPrefersEphemeralWebBrowserSession:), YES);
    }
    return orig_start(self, _cmd);
}

__attribute__((constructor))
static void init_ephemeral_auth(void) {
    Class cls = [ASWebAuthenticationSession class];
    if (!cls) {
        return;
    }

    Method mSet = class_getInstanceMethod(cls, @selector(setPrefersEphemeralWebBrowserSession:));
    if (mSet) {
        orig_setEphemeral = (void (*)(ASWebAuthenticationSession *, SEL, BOOL))method_getImplementation(mSet);
        method_setImplementation(mSet, (IMP)hooked_setEphemeral);
    }

    Method mGet = class_getInstanceMethod(cls, @selector(prefersEphemeralWebBrowserSession));
    if (mGet) {
        method_setImplementation(mGet, (IMP)hooked_prefersEphemeral);
    }

    Method mStart = class_getInstanceMethod(cls, @selector(start));
    if (mStart) {
        orig_start = (BOOL (*)(ASWebAuthenticationSession *, SEL))method_getImplementation(mStart);
        method_setImplementation(mStart, (IMP)hooked_start);
    }
}
