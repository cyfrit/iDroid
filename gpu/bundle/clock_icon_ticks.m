// SPDX-License-Identifier: GPL-3.0-or-later

#import <UIKit/UIKit.h>
#import <objc/runtime.h>

#include <stdlib.h>
#include <string.h>

@protocol HomeClockIcon
- (CADisplayLink *)displayLink;
- (void)setDisplayLink:(CADisplayLink *)link;
- (void)_resetTickTimer;
@end

static void (*nativeClockDisplayLink)(id, SEL);

static void resetClockIconDisplayLink(id<HomeClockIcon> icon, SEL selector) {
    // The graphics bundle also loads in processes that do not link UIKit.
    Class device = objc_lookUpClass("UIDevice");
    UIUserInterfaceIdiom idiom = device ? [[device currentDevice] userInterfaceIdiom]
                                        : UIUserInterfaceIdiomUnspecified;
    if (idiom != UIUserInterfaceIdiomPhone && idiom != UIUserInterfaceIdiomPad) {
        nativeClockDisplayLink(icon, selector);
        return;
    }

    CADisplayLink *link = [icon displayLink];
    if (link) {
        [link invalidate];
        [icon setDisplayLink:nil];
    }
    // SpringBoardHome's tick timer updates the hands at the next whole second
    // and re-arms itself. SpringBoardHome still owns the icon's visibility,
    // clock-change notifications and animation teardown.
    [icon _resetTickTimer];
}

__attribute__((constructor)) static void installClockIconTicking(void) {
    if (strcmp(getprogname(), "SpringBoard")) return;

    Class clockIcon = objc_lookUpClass("SBHClockApplicationIconImageView");
    SEL resetDisplayLink = sel_registerName("_resetDisplayLink");
    Method method = class_getInstanceMethod(clockIcon, resetDisplayLink);
    const struct { SEL name; const char *type; } required[] = {
        {resetDisplayLink, "v16@0:8"},
        {@selector(_resetTickTimer), "v16@0:8"},
        {@selector(displayLink), "@16@0:8"},
        {@selector(setDisplayLink:), "v24@0:8@16"},
    };
    // Check the SpringBoardHome ABI before installing the clock icon hook.
    for (size_t i = 0; i < sizeof required / sizeof *required; ++i) {
        Method candidate = class_getInstanceMethod(clockIcon, required[i].name);
        if (!candidate || strcmp(method_getTypeEncoding(candidate), required[i].type)) return;
    }
    nativeClockDisplayLink = (void *)method_getImplementation(method);
    if (!class_addMethod(clockIcon, resetDisplayLink, (IMP)resetClockIconDisplayLink,
                         method_getTypeEncoding(method)))
        method_setImplementation(method, (IMP)resetClockIconDisplayLink);
}
