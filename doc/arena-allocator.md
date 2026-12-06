# Arena Allocator


## Requirements

The arena allocator is used for dynamic allocation, most of it is for statement
data and statement lookup. While statements are fixed from within the config,
placeholder statements have the ability to expand and instantiate placeholder
values and turn them into concrete statements.

Likewise, the lookup map itself is dynamic, with its various buckets of tables
and queries. It cannot be allocated using a fixed model.

The usage is as follows:

- The statement map is allocated and controlled by both the daemon and
  the agents. The daemon loads the initial config and populates the trees,
- The agents allocate and instantiate additional statements and add them to
  the map
- The agents never *release* any memory, only ever allocate
- Any memory is always released only by the daemon

- Statement objects themselves, i.e. the metadata, is fixed
- Statement query strings (and maybe the statement name) are dynamic.

Statement names are normally not used within the agent directly, nor do they
have any critical programmatic significance other than for logging and
identifying purposes -- e.g. for a user to reference
such statements and make modifications to them (add a placeholder, change the
shape, and so on).

Thus, statement names can live outside of the statement block, reference by
a simple __u32 offset, in e.g. `STATEMENT_NAMES`

Statement queries also don't need to live within the statement body itself and
can also be referenced externally, e.g. `STATEMENT_QUERY`

Statement lookup data, e.g. if there is any metadata relating to statement
parameters, those are stored within the tree and not referenced directly by
the agent.

The statement therefore also has column pointers (i.e. which columns are
included) and their ordering in the query itself (which may be different than
the ordering in that particular query).

The statement's limit/offset amounts are either fixed within the query
(if they are not specified as variable )

- it looks up a query in the statement map
- if the query matches, it sends that query to the daemon, along with column and
  limit/offset parameters
- the daemon then retrieves the item from the cache and applies the
  transformations required to satisfy offset/limit/columns and so on
- OR, the daemon doesn't have the item in the cache, and the client issues
  the canonical query and then applies the transformations itself, or it
  queries the daemon again (not the most efficient)

### Pointer Types

```c++

struct {
    void *main_arena;
} bncl_arenas_g;

namespace bncl::arena {

namespace traits {
struct MainArena {
    static void* base() {
        return bncl_arenas_g.main_arena;
    }
};
}

// this is a template class for an arena pointer.. it holds a 'pointer' to a
// type T, and the Arena A contains a single trait that tells it where to find
// the base address
template <typename T, Arena A>
class ArenaPtr {
public:
    using Type = T;
    using Arena = A;
    // these two functions should do pointer math on the arena.. e.g.
    operator const T*() const {
        return reinterpret_cast<const T*>(A::base() + addr);
    }

    // and so on..
    operator T*() const;
    operator=(ArenaPtr& other);
    ArenaPtr(uint32_t addr) : addr(addr) {} 
private:
    uint32_t addr;
};
}

// Then to declare it in a class..
using bncl::arena::MainArena;
struct Statement {
    ArenaPtr<const char*, MainArena> stmt_name;
};
```

For pure/shared C code:

```c++
typedef uint32_t bncl_arptr;

#ifdef __cplusplus
#define BNCL_ARENA_PTR(T, arname) ArenaPtr<T, arname>
#else
#define BNCL_ARENA_PTR(T, arname) bncl_arptr
#endif

// and then common code can do

struct Statement {
    BNCL_ARENA_PTR(const char *, MainArena) name;
};
```

### Arena Allocator API

Barnacle Arena routines live in their own namespace, `bncl::arena`

The arena class can define its own functions internally, but at a basic level
it should look like this:

```c++
namespace bncl::arena {

template <typename ArenaTraits>
class Allocator {
public:
    template <typename T>
    using Ptr<T> = ArenaPtr<T, ArenaTraits>;

    template <typename T>
    static Ptr<T> arptr alloc(size_t n = 1);

    template <typename T>
    static bool release(Ptr<T> arptr, size_t n = 1);
}

using DefaultAllocator = Allocator<MainArena>;

template <typename T>
Ptr<T> alloc(size_t n = 1) {
    return DefaultAllocator::alloc<T>(n);
}

template <typename T>
bool release(Ptr<T> ptr, size_t n = 1) {
    return DefaultAllocator::release(ptr, n);
}
}
```

Common uses should do something like:

```
using bncl::arena;
auto obj = arena::alloc<MyObject>();
// obj is now ArenaPtr<Allocator, ArenaTraits>;
```