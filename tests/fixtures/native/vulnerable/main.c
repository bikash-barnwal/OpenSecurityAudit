#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    char name[16];
    strcpy(name, argv[1]); // expect: native.unsafe-copy
    printf(name); // expect: native.format-string
    return 0;
}
