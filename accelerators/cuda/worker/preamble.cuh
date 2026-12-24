typedef unsigned int uint32_t;
typedef unsigned long long uint64_t;
typedef int int32_t;
typedef long long int64_t;
#define HOST_INLINE __device__ __forceinline__
#define DEVICE_INLINE __device__ __forceinline__
#define HOST_DEVICE_INLINE __device__ __forceinline__
#define UNROLL _Pragma("unroll")
#define THROW_ICICLE_ERR(...) asm("trap;")
#define UINT32_MAX 0xffffffffu
template<class T> struct SharedMemory;
