# CLAUDE.md

## Project: Barnacle

Barnacle is a transparent query cache. See README for more information.
See architecture.txt for implementation details and design.

## Code Generation Guidlines:

- Use `#pragma once` rather than include guards for C++
- Prefer smaller and shorter names for variables and functions. this doesn't mean
  names that are necessarily incomprehensible, but they shouldn't be long names
  with more than one `_` separating them.
  - I've observed LLM do some stupid things. `lim` can be `limit`
- Prefer repeating code rather than being "clever" unless otherwise instructed
  clever means clever code that's hard to follow. Do not use obviously
  inefficient code and patterns just to avoid being 'clever'.
- Code should have more of a C flavor, even in C++. However:
  - Member variables for *large classes* (i.e. those with > 4 internal variables
    and one non-trivial (more than 30-line) non-static member function) should
    have an `m_` prefix in order to disambiguate function-level variables with
    object-level ones.
  - Constants should be `ALL_CAPS_WITH_UNDERSCORES`. If the flags are used
    exclusively within C++, they can be defined using `constexpr`
  - Prefer `std::string_view` over `std::string`
  - Prefer `std::span` over `std::vector`, especially on inputs
  - Prefer `std::array` over raw arrays, and over `std::vector` if fixed
  - Prefer iterator `begin`, `end` arguments for input and output over concrete
    types.
  - Don't return std::string/std::vector.. user passes them as out-values to be filled
  - When casting to structs in C++, don't use the full `struct XXX`
  - Features (non-exhaustive, non-exclusive that you can use):
    - `auto`
    - `if` and `while` init-statements
    - C++20 concepts
    - range iterators
    - bindings/unpackings
    - lambdas
    - rvalue references
    - `std::format`
    - `std::limits`
  - Things *not* to use:
    - I don't like C++ stdio
  
- Don't use "../" in include paths. Includes should be relative to the source
  root, which itself should be included in the include directories.
- Tests should be incremental and deterministic. They should not be "smart".
- If a struct or class has many boolean fields, they should be folded into
  bitfields, either via the bitfield specifier (`:`), or via a properly
  sized numeric field. Bitfield constants should be preceded via `F_` (and
  any namespaces they belong in... e.g. `BNCL_STMT_F_INSTANCE`). This makes
  the struct easier to read and clearly identifies these fields as booleans.
- Use fixed-width types for bitfields
- Reorder fields in structs in a way that makes them memory efficient (but
  don't pack them). Also be mindful of access order and so on. If a field
  is in the hotpath, it should be closer to the top. Also if a specific
  boolean field is in the hot path, it should be its own top level variable.

[//]: # (- Prefer C over C++ for simple files and tasks)
- C++ standard is C++20
- Project is `barnacle`; the internal prefix is `bncl`
  - `BNCL_` for macros, `bncl_` for C functions and structs that aren't static
  - namespaces: `bncl` (common), `bncl::daemon` (daemon), `bncl::agent` (ERTL-loaded agent)
  - built components are `bncl-daemon`, `libbnclagent.so` (the ERTL-loaded
    agent) and `libbnclattach.so` (which the daemon dlopens to perform
    ERTL); the command line itself is just `barnacle`
  - user-visible paths are spelled out: `/run/barnacle`, `/sys/fs/bpf/barnacle`,
    and the Valkey key prefix is `bncl:`
- Avoid `using namespace`, but `using` for specific things that appear
  many times in the code is ok if the full name is long. `using` should
  also be used for long template instantiations
- Avoid aggressive `typedef` and `using` unless there is a rather long and
  repetitive type (e.g. > ~20 chars) or it's a template type with more than
  a single parameter provided.
- On a mac, run `dev/setup.sh` once: it mirrors the container's own headers
    into `dev/ide_sysroot/` and CMakeLists.txt then configures against those, so
    `dev/ide_shims/` is not in use and nothing in it needs updating. Re-run it
    after changing `dev/Dockerfile`. See dev/README.md.
  - `dev/ide_shims/` is only the no-docker fallback. If you work in it, every
    declaration added there is a signature with no definition.
- Update CMakeLists.txt when adding/removing files/directories
- Use (4) spaces instead of tabs
- don't touch architecture.txt. You can read it, but never modify it.
- global (non-class) `extern` variables end in `_g` rather than beginning with `g_`
- global (non-class) `static` variables end in `_s` rather than beginning with `s_`
- file scope variables should either be `static`, unless in an anonymous namespaceor `extern`
- check CLAUDE.md for updates whenever you modify code.
- C++ integral casts/coalescing should use `static_cast` if at all necessry.
- Don't use '_' as a suffix for private variables
- Avoid placing implementation details in header comments.
- When documenting a function, use doxygen style comments, e.g. @param, @return, etc
- Avoid using overly generic names for non-nested classes like 'Pool', 'Lock',
  'Buffer', and so on.
- Don't invent new concepts or new terminologies without confirmation unless
  prompted
- When inventing new concepts, keep those concepts cordoned off and isolated,
  reducing the interface surface between hand-crafted design and LLM generated
  decisions.
- Pointers `*` and references `&` follow the type name, not the variable, so
  e.g. `T& foo` and not `T &foo`
- Prefer `size_t` or `unsigned` for loops, rather than `int`
- Use `unsigned` for all parameters and variables that should/can not be < 0
- Loop iterator name is `ii`, `kk`, `jj` and so on
- Try to document functions briefly, at least what their parameters do. Avoid
  long blocks of text or leaking implementation details, or writing
  justifications for your decisions. Just document the APIs you create.
  - don't leave parameters undocumented if it's not clear what they do.
    things like boolean error values might be self comprehensible, but others
    like pointer values might not.
  - Don't leave struct fields undocumented.
- Document struct fields with a human description of what it contains or what
  it does. Again, avoid the LLM tendency to provide justification or negation of
  what it does NOT do.
- Prefer header+source where possible
- Be somewhat intelligent about buffer reuse. Do not create two buffer member
  variables that can never be used at the same time, but rather keep a single
  buffer and use it in different ways depending on the state. This can be
  calle
- Avoid ternary operators. Prefer explicit `if ... else`
- Split larger (>10) line template member functions into declaration and
  definition. The definition should happen at the bottom of the file so as not
  to cause linker errors.
- Return values from syscalls should be `rv`
  - Return value from `send`, `write`, `sendmsg`, `sendto` etc is `nw`
  - Return value from `recv`, `read`, `recvmsg`, `recvfrom` etc is `nr`
- For C (enforce this also via clang-format):
  - Function declarations/definitions like this, e.g.
    ```c++
    static void
    function_name(type_t p1, type_t t2) etc
    ```
    For function names and/or qualifiers that are < 40 characters in total,
    they should be placed on one line, e.g. `bool do_something()` should be
    one line, whereas `static inline bncl_statement_map& get_current_map()`
    should be split as above.
- For C++, template declaration, parameters, qualifiers for both classes and
  and functions should look like:
  ```c++
  template <typename A, typename B>
  class Foo { /* ... */ };
  
  const Type&
  Class::function(args...);
  ```

## Code Modification Guidelines

For the time being, this project does not require any API or ABI compatibility.
The only thing which uses the project is the k8s demo.

Do not be afraid to change function names, reorder structures, change data types
return values and so on -- as long as it remains in line with the documentation.

The documentation is the single source of truth. Not the generated codebase.
  

## Document Reading Guidelines

Code samples in documents are not intended to be 100% syntactically correct.
They show C/C++ style code in a way that is easily understandable and often
emits proper function calling, error checking, and so on.

BPF arrays and maps are represented conveniently using bracket syntax e.g.
`bncl_ctrl_map[key]` while this is not syntactically correct and a BPF program
cannot access a map this way, it allows for an easy visualization.

The document is the authoritative source for the code generation, unless the
code itself is manually generated (and it will therefore appear in one of the
documents or itself saying so). If something is in the code and not in the
documents, it means that it needs to be removed.

## Thinking/Planning

You should rely on the author's competency. Don't implement or suggest features the
author hasn't requested unless you are specifically asked to come up with something.


## Grilling

Don't flood/spam with questions. Ask maximum three questions at a time.


## Comments

Comments should be minimal and concise. If there is some longer context, prefer
a list rather than a paragraph.

Don't add diagnostic and/or defensive remarks in comments. They are meant to
describe the specific code, not provide justifications.

For example:

```cpp
/*
 * Hand the daemon the agent's control channel.
 *
 * The agent made the socketpair but cannot give the daemon the far end -- it
 * has no way to reach the daemon yet, which is the whole problem. So we read
 * the descriptor number out of the target, duplicate it with pidfd_getfd, and
 * pass it on over the daemon's control socket.
 *
 * Not fatal on failure: the agent times out waiting for its hello and
 * intercepts nothing, which is the same as not being attached.
 */
static int handoff(pid_t pid, const char *lib)
{
```

should be written as:

```cpp
/**
 **
 * @brief Retrieves the control channel FD from the agent
 * @param pid (global) process id of the agent
 * @param lib the path to the ERTL-loaded library
 * @return the daemon's end of the control channel
 */ 
```

Use `[AISLOP]:` as a prefix for any longer (i.e. more than 3 lines) comment.

## Wording and styling

Do not use 'injection', use 'external runtime loading' or 'ERTL'

## SEE ALSO

Further guidelines in `doc/PROMPT.md`