# Two libraries: our own native part (fake packets, zero-copy relay) and the hev-socks5-tunnel TUN -> SOCKS5
# bridge. The bypass logic itself is Kotlin (app/src/main/java/.../core).
JNI_ROOT := $(call my-dir)

LOCAL_PATH := $(JNI_ROOT)
include $(CLEAR_VARS)
LOCAL_MODULE := unfilter
LOCAL_SRC_FILES := unfilter/fake.c unfilter/relay.c
LOCAL_CFLAGS += -Wall -O2
include $(BUILD_SHARED_LIBRARY)

include $(JNI_ROOT)/hev-socks5-tunnel/Android.mk
