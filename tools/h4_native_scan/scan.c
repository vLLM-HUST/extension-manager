// Linux-only CPU experiment. Build against libcrypto.so.3, no Python API.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef HAVE_OPENSSL_HEADERS
#include <openssl/evp.h>
#else
// Public OpenSSL 3 opaque EVP ABI for images without development headers.
typedef struct evp_md_ctx_st EVP_MD_CTX;
typedef struct evp_md_st EVP_MD;
typedef struct engine_st ENGINE;
extern EVP_MD_CTX *EVP_MD_CTX_new(void);
extern void EVP_MD_CTX_free(EVP_MD_CTX *);
extern const EVP_MD *EVP_sha256(void);
extern int EVP_DigestInit_ex(EVP_MD_CTX *, const EVP_MD *, ENGINE *);
extern int EVP_DigestUpdate(EVP_MD_CTX *, const void *, size_t);
extern int EVP_DigestFinal_ex(EVP_MD_CTX *, unsigned char *, unsigned int *);
#endif

typedef struct {
    size_t count;
    const char *const *paths;
    unsigned char *output;
    atomic_size_t next;
    atomic_int failure;
} Batch;

static int digest(const char *path, unsigned char *out, EVP_MD_CTX *md,
                  unsigned char *buffer) {
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return errno;
    struct stat st;
    int error = 0;
    if (fstat(fd, &st)) error = errno;
    else if (!S_ISREG(st.st_mode)) error = EINVAL;
    else if (EVP_DigestInit_ex(md, EVP_sha256(), NULL) != 1) error = EIO;
    while (!error) {
        ssize_t n = read(fd, buffer, 262144);
        if (!n) break;
        if (n < 0) {
            if (errno == EINTR) continue;
            error = errno;
        } else if (EVP_DigestUpdate(md, buffer, (size_t)n) != 1) error = EIO;
    }
    unsigned int length = 0;
    if (!error && (EVP_DigestFinal_ex(md, out, &length) != 1 || length != 32))
        error = EIO;
    if (close(fd) && !error) error = errno;
    return error;
}

static void *worker(void *arg) {
    Batch *b = arg;
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    unsigned char *buffer = malloc(262144);
    if (!md || !buffer) atomic_store(&b->failure, ENOMEM);
    while (!atomic_load(&b->failure)) {
        size_t i = atomic_fetch_add(&b->next, 1);
        if (i >= b->count) break;
        int error = digest(b->paths[i], b->output + i * 32, md, buffer);
        if (error) atomic_store(&b->failure, error);
    }
    free(buffer);
    EVP_MD_CTX_free(md);
    return NULL;
}

int hash_batch(size_t count, const char *const *paths, unsigned char *output,
               unsigned int threads) {
    if (!paths || !output || count > SIZE_MAX / 32 || !threads || threads > 8)
        return EINVAL;
    if (threads > count) threads = (unsigned int)count;
    Batch batch = {.count = count, .paths = paths, .output = output};
    atomic_init(&batch.next, 0);
    atomic_init(&batch.failure, 0);
    pthread_t ids[7];
    unsigned int started = 0;
    for (unsigned int i = 1; i < threads; ++i) {
        int err = pthread_create(&ids[started], NULL, worker, &batch);
        if (err) {
            atomic_store(&batch.failure, err);
            break;
        }
        ++started;
    }
    worker(&batch);
    for (unsigned int i = 0; i < started; ++i)
        if (pthread_join(ids[i], NULL)) abort(); // never return live pointers
    return atomic_load(&batch.failure);
}
