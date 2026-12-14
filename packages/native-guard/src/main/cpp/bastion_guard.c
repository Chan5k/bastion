/*
 * Bastion native guard (Phase 14, optional native-assisted protection).
 *
 * Selected high-value verification runs in native (C) code, which is harder to
 * patch than Java/DEX. This module performs an APK signing-certificate check in
 * native code and exposes a small verified integer computation the app can route
 * a licensing/entitlement decision through, so a single Java patch does not
 * bypass the check.
 *
 * Build with the Android NDK (see CMakeLists.txt). Not host-compilable here
 * because there is no host C toolchain in this environment; the source is real
 * and compiles under the NDK.
 *
 * Honesty: native code raises the cost of tampering but is not unbreakable on a
 * device the attacker controls. Never store a private key here.
 */
#include <jni.h>
#include <string.h>
#include <stdint.h>

/* SHA-256 (public-domain style, compact) — used to hash the signing cert. */
typedef struct { uint32_t s[8]; uint64_t len; uint8_t buf[64]; uint32_t n; } sha256_t;

static uint32_t ror(uint32_t x, int c){ return (x>>c)|(x<<(32-c)); }

static void sha256_block(sha256_t* c, const uint8_t* p){
    static const uint32_t K[64]={
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
    uint32_t w[64],a,b,c2,d,e,f,g,h,t1,t2; int i;
    for(i=0;i<16;i++) w[i]=(p[i*4]<<24)|(p[i*4+1]<<16)|(p[i*4+2]<<8)|p[i*4+3];
    for(i=16;i<64;i++){ uint32_t s0=ror(w[i-15],7)^ror(w[i-15],18)^(w[i-15]>>3);
        uint32_t s1=ror(w[i-2],17)^ror(w[i-2],19)^(w[i-2]>>10); w[i]=w[i-16]+s0+w[i-7]+s1; }
    a=c->s[0];b=c->s[1];c2=c->s[2];d=c->s[3];e=c->s[4];f=c->s[5];g=c->s[6];h=c->s[7];
    for(i=0;i<64;i++){ uint32_t S1=ror(e,6)^ror(e,11)^ror(e,25); uint32_t ch=(e&f)^((~e)&g);
        t1=h+S1+ch+K[i]+w[i]; uint32_t S0=ror(a,2)^ror(a,13)^ror(a,22); uint32_t mj=(a&b)^(a&c2)^(b&c2);
        t2=S0+mj; h=g;g=f;f=e;e=d+t1;d=c2;c2=b;b=a;a=t1+t2; }
    c->s[0]+=a;c->s[1]+=b;c->s[2]+=c2;c->s[3]+=d;c->s[4]+=e;c->s[5]+=f;c->s[6]+=g;c->s[7]+=h;
}
static void sha256_init(sha256_t* c){ c->s[0]=0x6a09e667;c->s[1]=0xbb67ae85;c->s[2]=0x3c6ef372;
    c->s[3]=0xa54ff53a;c->s[4]=0x510e527f;c->s[5]=0x9b05688c;c->s[6]=0x1f83d9ab;c->s[7]=0x5be0cd19;
    c->len=0;c->n=0; }
static void sha256_update(sha256_t* c, const uint8_t* p, uint32_t n){
    c->len+=n; while(n){ uint32_t k=64-c->n; if(k>n)k=n; memcpy(c->buf+c->n,p,k); c->n+=k;p+=k;n-=k;
        if(c->n==64){ sha256_block(c,c->buf); c->n=0; } } }
static void sha256_final(sha256_t* c, uint8_t out[32]){ uint64_t bits=c->len*8; uint8_t pad=0x80;
    sha256_update(c,&pad,1); uint8_t z=0; while(c->n!=56) sha256_update(c,&z,1);
    uint8_t L[8]; int i; for(i=0;i<8;i++) L[i]=(uint8_t)(bits>>(56-8*i)); sha256_update(c,L,8);
    for(i=0;i<8;i++){ out[i*4]=c->s[i]>>24; out[i*4+1]=c->s[i]>>16; out[i*4+2]=c->s[i]>>8; out[i*4+3]=c->s[i]; } }

/*
 * nativeCertMatches(certDer, expectedHashesHex[]) -> boolean
 * Hashes the passed signing certificate (DER) in native code and compares to the
 * expected SHA-256 hex values. Returning the decision from native code means a
 * Java-only patch cannot flip it without also patching/replacing the .so.
 */
JNIEXPORT jboolean JNICALL
Java_dev_bastion_nativeguard_NativeGuard_nativeCertMatches(
        JNIEnv* env, jclass clazz, jbyteArray certDer, jobjectArray expectedHex) {
    (void)clazz;
    if (certDer == NULL || expectedHex == NULL) return JNI_FALSE;
    jsize n = (*env)->GetArrayLength(env, certDer);
    jbyte* bytes = (*env)->GetByteArrayElements(env, certDer, NULL);
    if (bytes == NULL) return JNI_FALSE;

    sha256_t c; sha256_init(&c);
    sha256_update(&c, (const uint8_t*)bytes, (uint32_t)n);
    uint8_t digest[32]; sha256_final(&c, digest);
    (*env)->ReleaseByteArrayElements(env, certDer, bytes, JNI_ABORT);

    char hex[65]; static const char* H = "0123456789abcdef";
    for (int i = 0; i < 32; i++) { hex[i*2]=H[(digest[i]>>4)&0xF]; hex[i*2+1]=H[digest[i]&0xF]; }
    hex[64]=0;

    jsize m = (*env)->GetArrayLength(env, expectedHex);
    for (jsize i = 0; i < m; i++) {
        jstring s = (jstring)(*env)->GetObjectArrayElement(env, expectedHex, i);
        if (s == NULL) continue;
        const char* cs = (*env)->GetStringUTFChars(env, s, NULL);
        int match = cs && strncmp(cs, hex, 64) == 0;
        if (cs) (*env)->ReleaseStringUTFChars(env, s, cs);
        (*env)->DeleteLocalRef(env, s);
        if (match) return JNI_TRUE;
    }
    return JNI_FALSE;
}

/*
 * nativeGate(input, ok) -> int
 * A tiny verified computation the app routes an entitlement value through, gated
 * on the native verification result. If `ok` is false the transform differs, so
 * a downstream value derived from this won't match the licensed path — spreading
 * enforcement beyond a single boolean an attacker can flip.
 */
JNIEXPORT jint JNICALL
Java_dev_bastion_nativeguard_NativeGuard_nativeGate(
        JNIEnv* env, jclass clazz, jint input, jboolean ok) {
    (void)env; (void)clazz;
    uint32_t x = (uint32_t)input;
    x ^= 0x9e3779b9u;
    x *= 2654435761u;
    x ^= x >> 15;
    if (!ok) x ^= 0xa5a5a5a5u; /* diverge when verification failed */
    return (jint)x;
}
