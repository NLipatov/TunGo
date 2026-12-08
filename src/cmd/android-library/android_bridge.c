#include <jni.h>
#include <stdlib.h>
#include "_cgo_export.h"

static JavaVM *vm;
static jobject service;
static jmethodID open_tun,protect_socket,foreground,state_changed;

static JNIEnv *environment(int *attached){
    JNIEnv *env=NULL;*attached=0;
    if((*vm)->GetEnv(vm,(void **)&env,JNI_VERSION_1_6)!=JNI_OK){
        if((*vm)->AttachCurrentThread(vm,&env,NULL)!=JNI_OK)return NULL;
        *attached=1;
    }return env;
}
JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *machine,void *reserved){(void)reserved;vm=machine;return JNI_VERSION_1_6;}
JNIEXPORT jboolean JNICALL Java_io_tungo_vpn_TunGoVpnService_nativeStart(JNIEnv *env,jobject self,jstring root){
    if(!service){
        service=(*env)->NewGlobalRef(env,self);jclass cls=(*env)->GetObjectClass(env,self);
        open_tun=(*env)->GetMethodID(env,cls,"openTun","(Ljava/lang/String;)I");
        protect_socket=(*env)->GetMethodID(env,cls,"protectSocket","(I)Z");
        foreground=(*env)->GetMethodID(env,cls,"setActive","(Z)V");
        state_changed=(*env)->GetMethodID(env,cls,"setState","(Ljava/lang/String;)V");(*env)->DeleteLocalRef(env,cls);
    }
    const char *path=(*env)->GetStringUTFChars(env,root,NULL);
    int ok=TungoAndroidStart((char *)path);(*env)->ReleaseStringUTFChars(env,root,path);return ok?JNI_TRUE:JNI_FALSE;
}
JNIEXPORT void JNICALL Java_io_tungo_vpn_TunGoVpnService_nativeStop(JNIEnv *env,jobject self){(void)self;TungoAndroidStop();if(service){(*env)->DeleteGlobalRef(env,service);service=NULL;}}
JNIEXPORT void JNICALL Java_io_tungo_vpn_TunGoVpnService_nativeDisconnect(JNIEnv *env,jobject self){(void)env;(void)self;TungoAndroidDisconnect();}
int platform_open_tun(const char *configuration){
    int attached;JNIEnv *env=environment(&attached);if(!env)return -1;
    jstring text=(*env)->NewStringUTF(env,configuration);int fd=(*env)->CallIntMethod(env,service,open_tun,text);(*env)->DeleteLocalRef(env,text);
    if((*env)->ExceptionCheck(env)){(*env)->ExceptionClear(env);fd=-1;}
    if(attached)(*vm)->DetachCurrentThread(vm);return fd;
}
int platform_protect(int fd){
    int attached;JNIEnv *env=environment(&attached);if(!env)return 0;
    int ok=(*env)->CallBooleanMethod(env,service,protect_socket,fd);
    if((*env)->ExceptionCheck(env)){(*env)->ExceptionClear(env);ok=0;}
    if(attached)(*vm)->DetachCurrentThread(vm);return ok;
}
void platform_foreground(int active){
    int attached;JNIEnv *env=environment(&attached);if(!env)return;
    (*env)->CallVoidMethod(env,service,foreground,active?JNI_TRUE:JNI_FALSE);
    if((*env)->ExceptionCheck(env))(*env)->ExceptionClear(env);
    if(attached)(*vm)->DetachCurrentThread(vm);
}
void platform_state(const char *state){
    int attached;JNIEnv *env=environment(&attached);if(!env)return;
    jstring text=(*env)->NewStringUTF(env,state);
    if(text){(*env)->CallVoidMethod(env,service,state_changed,text);(*env)->DeleteLocalRef(env,text);}
    if((*env)->ExceptionCheck(env))(*env)->ExceptionClear(env);
    if(attached)(*vm)->DetachCurrentThread(vm);
}
