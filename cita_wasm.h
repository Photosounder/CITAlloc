#ifdef __wasm__

// Implementation part that suppresses the default allocator
#ifdef CITA_WASM_IMPLEMENTATION_PART1

  // Needed to stop the linker from adding the default implementation
  #include <stddef.h>	// for NULL
  void *(malloc)(size_t size) { (void) size; return NULL; }
  void (free)(void *ptr) { (void) ptr; }
  void *(calloc)(size_t nmemb, size_t size) { (void) nmemb; (void) size; return NULL; }
  void *(realloc)(void *ptr, size_t size)  { (void) ptr; (void) size; return NULL; }

#else // CITA_WASM_IMPLEMENTATION_PART1

// Header part
  #ifndef H_CITA_WASM
  #define H_CITA_WASM
  
    #ifndef CITA_INDEX_TYPE
      #ifdef CITA_WASM_THREADS
      #define CITA_INDEX_TYPE uint32_t
      #else
      #define CITA_INDEX_TYPE uint16_t	// means there can only be 65532 allocations
      #endif
    #endif

    #include "cit_alloc.h"
    #define __wasilibc___functions_malloc_h
    extern void *cita_wasm_malloc(size_t size, const char *filename, const char *func, int line);
    extern void cita_wasm_free(void *ptr, const char *filename, const char *func, int line);
    extern void *cita_wasm_calloc(size_t nmemb, size_t size, const char *filename, const char *func, int line);
    extern void *cita_wasm_realloc(void *ptr, size_t size, const char *filename, const char *func, int line);
    #define malloc(s) cita_wasm_malloc((s), __FILE_NAME__, __func__, __LINE__)
    #define free(p) cita_wasm_free((p), __FILE_NAME__, __func__, __LINE__)
    #define calloc(n,s) cita_wasm_calloc((n), (s), __FILE_NAME__, __func__, __LINE__)
    #define realloc(p,s) cita_wasm_realloc((p), (s), __FILE_NAME__, __func__, __LINE__)
    
    extern size_t cita_wasm_alloc_enough_pattern(void **buffer, size_t needed_count, size_t alloc_count, size_t size_elem, double inc_ratio, uint8_t pattern, const char *filename, const char *func, int line);
    // The usual case, a buffer already big enough, is only a comparison where alloc_enough() is used, the function being called to grow it
    static inline size_t cita_wasm_alloc_enough_inline(void **buffer, size_t needed_count, size_t alloc_count, size_t size_elem, double inc_ratio, uint8_t pattern, const char *filename, const char *func, int line)
    {
      // Grow only when the current capacity is insufficient
      if (needed_count <= alloc_count)
        return alloc_count;
      return cita_wasm_alloc_enough_pattern(buffer, needed_count, alloc_count, size_elem, inc_ratio, pattern, filename, func, line);
    }
    #define alloc_enough(b, nc, acp, se, ir)	*(acp) = cita_wasm_alloc_enough_inline(b, nc, *(acp), se, ir, 0, __FILE_NAME__, __func__, __LINE__)

    extern const char *cita_get_filename(const char *path);
    extern char input_info[60];
    #define ADD_CITA_INFO \
	int clear_info = (cita_input_info == NULL); \
	if (cita_input_info==NULL) { \
		snprintf(input_info, sizeof(input_info), "%s():%d in %s", func, line, cita_get_filename(filename)); \
		cita_input_info = input_info; \
		}
  #define RESET_CITA_INFO \
	  if (clear_info) cita_input_info = NULL;
  
  #endif // H_CITA_WASM
  
// Core implementation
  #ifdef CITA_WASM_IMPLEMENTATION_PART2
  
    #if defined(CITA_WASM_THREADS) || defined(CITA_WASM_RUNNER_STACK_SIZE)
    static uintptr_t cita_wasm_allocator_lock_owner;
    static size_t cita_wasm_allocator_lock_depth;
    #ifdef CITA_WASM_THREADS
    static _Thread_local uint8_t cita_wasm_thread_marker;
    #endif

    static uintptr_t cita_wasm_runner_token(void)
    {
	#ifdef CITA_WASM_THREADS
	// Identify the runner through its private TLS block regardless of stack location
	return (uintptr_t) &cita_wasm_thread_marker + 1;
	#else
	// Derive a nonzero identity from the runner's private stack slice
	return (((uintptr_t) __builtin_frame_address(0) - 1) / CITA_WASM_RUNNER_STACK_SIZE) + 1;
	#endif
    }
    #endif

    static void cita_wasm_allocator_lock(void)
    {
	#if defined(CITA_WASM_THREADS) || defined(CITA_WASM_RUNNER_STACK_SIZE)
	// Identify the runner through its private stack slice
	uintptr_t token = cita_wasm_runner_token();

	// Serialize allocator access while permitting callbacks into the owning runner
	for (;;)
	{
		uintptr_t owner = __atomic_load_n(&cita_wasm_allocator_lock_owner, __ATOMIC_ACQUIRE);
		if (owner == token)
		{
			cita_wasm_allocator_lock_depth++;
			return;
		}
		if (owner == 0)
		{
			uintptr_t expected = 0;
			if (__atomic_compare_exchange_n(&cita_wasm_allocator_lock_owner, &expected, token, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
			{
				cita_wasm_allocator_lock_depth = 1;
				return;
			}
		}
	}
	#endif
    }

    static void cita_wasm_allocator_unlock(void)
    {
	#if defined(CITA_WASM_THREADS) || defined(CITA_WASM_RUNNER_STACK_SIZE)
	// Identify the runner through its private stack slice
	uintptr_t token = cita_wasm_runner_token();

	// Reject mismatched releases before changing the recursion depth
	if (__atomic_load_n(&cita_wasm_allocator_lock_owner, __ATOMIC_RELAXED) != token || cita_wasm_allocator_lock_depth == 0)
		__builtin_trap();

	// Publish availability after the outermost release
	cita_wasm_allocator_lock_depth--;
	if (cita_wasm_allocator_lock_depth == 0)
		__atomic_store_n(&cita_wasm_allocator_lock_owner, 0, __ATOMIC_RELEASE);
	#endif
    }

    #define CITA_ALIGN 16		// all allocations will be aligned to 16 bytes
    #define CITA_MAP_SCALE 14		// means a map cell covers 16 kB
    #define CITA_FREE_PATTERN 0xC5	// optional but makes the whole heap very neat
    #define CITA_INFO_LEN 56

    extern unsigned char __heap_base;
    #define CITA_MEM_START ((uintptr_t) &__heap_base)
    #define CITA_MEM_END ((CITA_ADDR_TYPE) __builtin_wasm_memory_size(0) << 16)
    #define CITA_MEM_ENLARGE(new_end) { __builtin_wasm_memory_grow(0, ((new_end)-CITA_MEM_END+(((CITA_ADDR_TYPE) 1<<16)-1))>>16); }
    static void cita_wasm_mem_shrink(void);
    #define CITA_MEM_SHRINK() { cita_wasm_mem_shrink(); }
    #define CITA_PTR(addr) ((void *) (addr))
    #define CITA_ADDR(ptr) ((uintptr_t) (ptr))

    char cita_report_cmd[256];
    #define CITA_PRINT(fmt, ...) { snprintf(cita_report_cmd, sizeof(cita_report_cmd), "Print "fmt, ##__VA_ARGS__); wahe_run_command(cita_report_cmd); }
    #define CITA_REPORT(fmt, ...) { CITA_PRINT(fmt, ##__VA_ARGS__) wahe_run_command("Debug pause"); wahe_run_command("Debug break"); }
    
    #define CITA_IMPLEMENTATION
    #include "cit_alloc.h"

static void cita_wasm_mem_shrink(void)
{
	// Check whether enough WebAssembly memory can be recovered
	CITA_ADDR_TYPE new_end = cita_shrink_new_end((CITA_ADDR_TYPE) 64 << 10, 16);
	if (new_end == CITA_MEM_END)
		return;

	// Report the shrink opportunity to the host
	snprintf(cita_report_cmd, sizeof(cita_report_cmd), "Shrink memory to %zu bytes", (size_t) new_end);
	wahe_run_command(cita_report_cmd);
}

char input_info[60];

const char *cita_get_filename(const char *path)
{
	for (int i=strlen(path)-1; i >= 0; i--)
		if (path[i] == '/' || path[i] == '\\')
			return &path[i+1];
	return path;
}

void *cita_wasm_malloc(size_t size, const char *filename, const char *func, int line)
{
	// Protect the allocator when runner synchronization is enabled
	cita_wasm_allocator_lock();
	ADD_CITA_INFO
	void *ptr = cita_malloc(size);
	RESET_CITA_INFO
	// Release the optional allocator protection
	cita_wasm_allocator_unlock();
	return ptr;
}

void cita_wasm_free(void *ptr, const char *filename, const char *func, int line)
{
	// Protect the allocator when runner synchronization is enabled
	cita_wasm_allocator_lock();
	cita_free(ptr);
	// Release the optional allocator protection
	cita_wasm_allocator_unlock();
}

void *cita_wasm_calloc(size_t nmemb, size_t size, const char *filename, const char *func, int line)
{
	// Protect the allocator when runner synchronization is enabled
	cita_wasm_allocator_lock();
	ADD_CITA_INFO
	void *ptr = cita_calloc(nmemb, size);
	RESET_CITA_INFO
	// Release the optional allocator protection
	cita_wasm_allocator_unlock();
	return ptr;
}

void *cita_wasm_realloc(void *ptr, size_t size, const char *filename, const char *func, int line)
{
	// Protect the allocator when runner synchronization is enabled
	cita_wasm_allocator_lock();
	ADD_CITA_INFO
	void *new_ptr = cita_realloc(ptr, size);
	RESET_CITA_INFO
	// Release the optional allocator protection
	cita_wasm_allocator_unlock();
	return new_ptr;
}

// This one is added just so that it can report info from the caller
size_t cita_wasm_alloc_enough_pattern(void **buffer, size_t needed_count, size_t alloc_count, size_t size_elem, double inc_ratio, uint8_t pattern, const char *filename, const char *func, int line)
{
	size_t newsize;
	void *p;

	// Protect direct allocator access when runner synchronization is enabled
	cita_wasm_allocator_lock();

	if (needed_count > alloc_count)
	{
		newsize = (double) needed_count * inc_ratio + 0.9999999999999999;

		// Try realloc to the new larger size
		ADD_CITA_INFO
		p = cita_realloc(*buffer, newsize * size_elem);
		RESET_CITA_INFO

		if (p == NULL)
		{
			CITA_REPORT("cita_realloc(*buffer=%p, size=%zu) failed.\n", (void *) *buffer, newsize * size_elem);
			// Release the optional allocator protection before returning
			cita_wasm_allocator_unlock();
			return alloc_count;
		}
		else
			*buffer = p;

		// Set the new bytes
		memset(&((uint8_t *)(*buffer))[alloc_count * size_elem], pattern, (newsize-alloc_count) * size_elem);

		alloc_count = newsize;
	}

	// Release the optional allocator protection
	cita_wasm_allocator_unlock();
	return alloc_count;
}

  #endif // CITA_WASM_IMPLEMENTATION_PART2

#endif // CITA_WASM_IMPLEMENTATION_PART1

#endif // __wasm__
