#include <errno.h>
#include <jni.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <android/log.h>

#define LOG_TAG "ByeDpiJNI"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)

extern int server_fd;
int main(int argc, char **argv);

static pthread_mutex_t proxy_mutex = PTHREAD_MUTEX_INITIALIZER;
static int proxy_running = 0;

int __wrap_daemon(__attribute__((unused)) int nochdir, __attribute__((unused)) int noclose) {
    LOGI("daemon mode is not supported in the native worker");
    errno = EPERM;
    return -1;
}

JNIEXPORT jint JNICALL
Java_com_netrouter_android_ByeDpiNative_jniStartProxy(
    JNIEnv *env,
    __attribute__((unused)) jobject thiz,
    jobjectArray args
) {
    pthread_mutex_lock(&proxy_mutex);
    if (proxy_running) {
        pthread_mutex_unlock(&proxy_mutex);
        LOGI("byedpi already running");
        return -1;
    }
    proxy_running = 1;
    server_fd = -1;
    pthread_mutex_unlock(&proxy_mutex);

    int argc = (*env)->GetArrayLength(env, args);
    char **argv = calloc((size_t) argc + 1, sizeof(char *));
    int result = -1;
    if (!argv) {
        pthread_mutex_lock(&proxy_mutex);
        proxy_running = 0;
        pthread_mutex_unlock(&proxy_mutex);
        return -1;
    }

    for (int i = 0; i < argc; i++) {
        jstring arg = (jstring) (*env)->GetObjectArrayElement(env, args, i);
        if (!arg) {
            goto cleanup;
        }
        const char *arg_str = (*env)->GetStringUTFChars(env, arg, NULL);
        if (arg_str) {
            argv[i] = strdup(arg_str);
            (*env)->ReleaseStringUTFChars(env, arg, arg_str);
        }
        (*env)->DeleteLocalRef(env, arg);
        if (!argv[i]) {
            goto cleanup;
        }
    }

    LOGI("starting byedpi with %d args", argc);
    result = main(argc, argv);
    LOGI("byedpi exited with code %d", result);

cleanup:
    pthread_mutex_lock(&proxy_mutex);
    proxy_running = 0;
    server_fd = -1;
    pthread_mutex_unlock(&proxy_mutex);

    for (int i = 0; i < argc; i++) {
        free(argv[i]);
    }
    free(argv);
    return result;
}

JNIEXPORT jint JNICALL
Java_com_netrouter_android_ByeDpiNative_jniStopProxy(
    __attribute__((unused)) JNIEnv *env,
    __attribute__((unused)) jobject thiz
) {
    LOGI("stopping byedpi");
    pthread_mutex_lock(&proxy_mutex);
    int result = (proxy_running && server_fd >= 0) ? shutdown(server_fd, SHUT_RDWR) : -1;
    pthread_mutex_unlock(&proxy_mutex);
    return result;
}
