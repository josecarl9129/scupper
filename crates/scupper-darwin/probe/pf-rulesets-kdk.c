/* Independent KDK reference: emit measured values without enforcing the pin. */
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <sys/types.h>
#include <sys/ioctl.h>
#include <net/pfvar.h>
#define SCUPPER_RULESET_FROM_SDK "false"
#define SCUPPER_RULESET_LAYOUT_SOURCE "kdk"
#include "pf-rulesets-values.h"
int main(void) {
    printf("{");
    ruleset_layout();
    printf("\"end\":true}\n");
    return ferror(stdout) ? 1 : 0;
}
