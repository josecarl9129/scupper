/* Shared output for SDK/transcription and independently compiled KDK headers.
 * No assertions here: a compiling KDK mismatch must remain measurable. */
#define RULESET_FIELD(field) \
    printf("\"" #field "\":{\"offset\":%zu,\"size\":%zu,\"alignment\":%zu", \
           offsetof(struct pfioc_ruleset, field), \
           sizeof(((struct pfioc_ruleset *)0)->field), \
           _Alignof(__typeof__(((struct pfioc_ruleset *)0)->field)))
static void ruleset_layout(void) {
    printf("\"pfioc_ruleset\":{\"from_sdk_header\":%s,\"layout_source\":\"%s\","
           "\"size\":%zu,\"alignment\":%zu,\"fields\":{",
           SCUPPER_RULESET_FROM_SDK, SCUPPER_RULESET_LAYOUT_SOURCE,
           sizeof(struct pfioc_ruleset), _Alignof(struct pfioc_ruleset));
    RULESET_FIELD(nr); printf("},");
    RULESET_FIELD(path);
    printf(",\"array_length\":%zu},", sizeof(((struct pfioc_ruleset *)0)->path) / sizeof(char));
    RULESET_FIELD(name);
    printf(",\"array_length\":%zu}}},", sizeof(((struct pfioc_ruleset *)0)->name) / sizeof(char));
    printf("\"DIOCGETRULESETS\":%lu,\"DIOCGETRULESET\":%lu,",
           (unsigned long)DIOCGETRULESETS, (unsigned long)DIOCGETRULESET);
}
#undef RULESET_FIELD
