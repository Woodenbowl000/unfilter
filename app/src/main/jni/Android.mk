# Two libraries: our own small helper (fake packets) and the hev-socks5-tunnel TUN -> SOCKS5 bridge.
# Our bypass engine itself is Kotlin (app/src/main/java/.../core).
JNI_ROOT := $(call my-dir)

LOCAL_PATH := $(JNI_ROOT)
include $(CLEAR_VARS)
LOCAL_MODULE := unfilter
LOCAL_SRC_FILES := unfilter/fake.c
LOCAL_CFLAGS += -Wall -O2
include $(BUILD_SHARED_LIBRARY)

include $(JNI_ROOT)/hev-socks5-tunnel/Android.mk
