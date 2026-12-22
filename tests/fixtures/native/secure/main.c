#include <stdio.h>

int main(int argc, char **argv) {
    char name[16];
    snprintf(name, sizeof name, "%s", argc > 1 ? argv[1] : "");
    printf("%s", name);
    return 0;
}
