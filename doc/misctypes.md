## Miscellaneous Types

These are some helper types common to Barnacle, but are not strictly part of
the project

#### Freelist Helper

```c++
// Flist should have an implementation for the specific memory layout and
// type semantics of a freelisr
template <typename FList> class Freelist {
public:
    FList::Idx pop(FList::Type& t, size_t tries = 100);
    void FList::Idx push(FList::Type& t, FList::Idx index);
    size_t size(FList::Type& t);
};
```

#### Atomic Helper

Place this in a file `common/bncl_utils.h`

```c++
#ifdef __BPF__
  #define BNCL_ATOMIC(T) T
#ifdef __cplusplus
  #include <atomic>
  template <typename T>
  struct bncl_atomic_check {
      static_assert(std::atomic<T>::is_always_lock_free, "Must be lock-free");
      static_assert(sizeof(std::atomic<T>) == sizeof(T), "Size mismatch");
      static_assert(alignof(std::atomic<T>) == alignof(T), "Alignment mismatch");
      using type = std::atomic<T>;
  };
  #define BNCL_ATOMIC(T) typename arena_atomic_check<T>::type
#else
  #include <stdatomic.h>
  #define BNCL_ATOMIC(T) _Atomic(T)
#endif
```

Variables that are frequently accessed atomically can be defined as such