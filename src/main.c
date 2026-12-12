/* Mini WAF entry point (bootstrap; grows as modules are added). */
#include <stdio.h>
#include <stdlib.h>

#include "version.h"

int main(void)
{
    printf("%s %s\n", MINIWAF_NAME, MINIWAF_VERSION);
    return EXIT_SUCCESS;
}
