/*                  Compact Info Table Allocator
                          by Michel Rouzic

The goal of CIT Alloc is to keep a compact information table that
contains 100% of the information about allocated buffers and the
free spaces between them in a compact table that can contain extra
information about each buffer for the purpose of visualising the
memory layout.

- There is no overhead outside of the table for buffers, so a
  buffer may well start right after the previous one.
- The information table is compact and movable so it can be 
  conveniently copied to another memory outside of its module for
  analysis.
- The information table is just a buffer among others that can be
  enlarged and moved by realloc().
- Elements of the table point to each other, but the table is
  meant to be traversed linearly.
- The table naturally prevents operations on invalid buffers such
  as double-freeing. Attempting to free or realloc a non-heap
  buffer is also detected and reported.
- The following errors are reported through a printf-like macro:
	- Trying to enlarge memory more than possible
	- Giving free/realloc a pointer that is inside a buffer
	- Giving free/realloc a pointer that isn't in the heap
	- Giving free/realloc a pointer that isn't found
	- Zero size malloc
- Any function can make cita_input_info point to a string to
  override any info until cita_input_info is set to NULL again.
  For instance you can do cita_input_info = "my_function():123";
  so that any allocation will store that info until you unset it.

How can the information table be read correctly:
- The 4 bytes "CITA" will always be written at CITA_MEM_START.
- Following this signature, a 4-byte integer indicates the offset
  from CITA_MEM_START to a string that contains enough information
  to infer how to decode the rest of the data, such as the CIT
  Alloc version or the size of various table elements.
- Consult cita_table_t to find data at the right offsets, but keep
  in mind that the offset will be different depending on whether
  it's in 32 or 64 bits (for instance you might have a 64-bit host
  but a 32-bit CIT Alloc-using module).
- Regularly update timestamp at its correct offset so that it can
  be used for storing buffer creation and modification dates.

Defines that need to be provided before including this file:
CITA_ALIGN: Alignment size in bytes, e.g. 16
CITA_INDEX_TYPE: Index type defined as uint?_t
CITA_INFO_LEN: length of the info string in the table
CITA_MEM_START: Start address of the memory where everything will
  be allocated and written
CITA_MEM_END: A way to obtain the address of the end of the memory
CITA_MEM_ENLARGE(new_end): A way to enlarge the memory, doesn't
  need to return anything
CITA_MEM_SHRINK(): Optional way to shrink the memory
CITA_PTR(addr): How to turn a CITA address into an actual pointer.
  This enables the use of CITA inside buffers where "addresses"
  are indices.
CITA_ADDR(ptr): Does the reverse of CITA_PTR()
CITA_PRINT(fmt, ...): A printf-like function to just print
CITA_REPORT(fmt, ...): A printf-like function to report serious
  errors by the caller

Optional:
CITA_MAP_SCALE: Enables the map and defines the power of 2 for the
  size of one cell of the map, e.g. 14 means a cell covers 16 kB.
CITA_FREE_PATTERN: A byte pattern, e.g. 0xE6, that if set will be
  used to erase all unused bytes between CITA_MEM_START and
  CITA_MEM_END
CITA_INIT_ELEM_AS: Changes the default initial allocation size of
  the CITA table
CITA_ALWAYS_CHECK_LINKS: All functions will check the integrity of
  the links between the table elements
CITA_EXCLUDE_STRING_H: To avoid including <string.h>
CITA_EXCL_TIME: Exclude timestamps from the info table
CITA_TLS: Storage-class specifier for the input info pointer
CITA_TLS_HEAP: Storage-class specifier for globals, used when
  different threads have different heaps
CITA_ADDR_TYPE: Address type defined as uint?_t
CITA_MAPINDEX_TYPE: Map range index type, depends on the maximum
  expected cell count in the map
CITA_MAPSIZE_TYPE: Map free-space size type. Defaults to
  CITA_MAPINDEX_TYPE
CITA_GAP_LINKS: Add free-space run boundary links to each entry
CITA_GAP_LINK_SCALE: Power of 2 for fake gap-link boundaries.
  Defaults to CITA_MAP_SCALE when the map is enabled, otherwise 16.
CITA_PADDING: Padding size between buffers. Reveals buffer
  overruns.
CITA_TIME_IS_COUNTER: Makes the timestamps be the event counter

*/

#ifndef H_CITA
#define H_CITA

#include <stdint.h>

extern void *cita_malloc(size_t size);
extern void cita_free(void *ptr);
extern void *cita_calloc(size_t nmemb, size_t size);
extern void *cita_realloc(void *ptr, size_t size);

#ifndef CITA_ADDR_TYPE
  #define CITA_ADDR_TYPE uintptr_t
#endif

#ifndef CITA_INDEX_TYPE
  #define CITA_INDEX_TYPE uint32_t
#endif

#ifndef CITA_MAPINDEX_TYPE
  #define CITA_MAPINDEX_TYPE uint32_t
#endif

#ifndef CITA_MAPSIZE_TYPE
  #define CITA_MAPSIZE_TYPE CITA_MAPINDEX_TYPE
#endif

#ifndef CITA_TLS
  #define CITA_TLS
#endif

#ifndef CITA_TLS_HEAP
  #define CITA_TLS_HEAP
#endif

extern CITA_INDEX_TYPE cita_table_find_buffer(CITA_ADDR_TYPE addr, const int start_only);
extern CITA_ADDR_TYPE cita_find_end_addr();

CITA_TLS extern char *cita_input_info;

#endif // H_CITA

#ifdef CITA_IMPLEMENTATION

#ifndef CITA_EXCLUDE_STRING_H
  #include <string.h>
#endif

// Not An Index
#define NAI ((CITA_INDEX_TYPE) -1)

#ifndef CITA_INIT_ELEM_AS
  #define CITA_INIT_ELEM_AS 16
#endif

#ifndef CITA_PADDING
  #define CITA_PADDING 0
#endif

#ifdef CITA_MAP_SCALE
  #define CITA_MAP_CELL_SIZE ((CITA_ADDR_TYPE) 1 << CITA_MAP_SCALE)
  #define CITA_MAP_COUNT_MIN cita_map_count_for(CITA_MEM_END)
  #define CITA_MAP_INDEX_NAI ((CITA_MAPINDEX_TYPE) -1)
  #define CITA_MAP_SPACE_MAX ((CITA_MAPSIZE_TYPE) -1)
#endif

#pragma pack(push, 1)
typedef struct
{
	#ifndef CITA_EXCL_TIME
	int32_t time_created, time_modified;
	#endif
	#ifdef CITA_ALWAYS_CHECK_LINKS
	int8_t link;
	#endif
	#if CITA_INFO_LEN > 0
	char info[CITA_INFO_LEN];
	#endif
} cita_extra_t;

typedef struct
{
	CITA_INDEX_TYPE prev_index, next_index;
	#ifdef CITA_GAP_LINKS
	CITA_INDEX_TYPE prev_gap_index, next_gap_index;
	#endif
	CITA_ADDR_TYPE addr, addr_end;
	#ifdef CITA_MAP_SCALE
	CITA_MAPINDEX_TYPE map_start, map_end;
	#endif
	cita_extra_t extra;
} cita_elem_t;

#ifdef CITA_MAP_SCALE
typedef struct
{
	CITA_INDEX_TYPE index;
	CITA_MAPSIZE_TYPE free_space;
} cita_map_cell_t;
#endif
#pragma pack(pop)

typedef struct
{
	char cita_signature[4];
	int32_t version_offset;
	CITA_INDEX_TYPE available_index;
	volatile int32_t timestamp;	// meant to be updated by the host
	cita_elem_t *elem;
	size_t elem_count, elem_as;
	int32_t event_counter;
	int8_t shrink_in_progress, table_resizing;
	#ifdef CITA_MAP_SCALE
	int8_t map_resizing;
	size_t map_count;		// 0 until the map is ready
	CITA_ADDR_TYPE map_dirty_start, map_dirty_end;	// addresses whose map cells must be rebuilt
	#endif
	char cita_version[96];
} cita_table_t;

CITA_TLS_HEAP cita_table_t *ct=NULL;
CITA_TLS char *cita_input_info=NULL;

// Every report ends with the info about the caller
#define CITA_REPORT_INFO(fmt, ...) CITA_REPORT(fmt ". Input info says \"%s\"", ##__VA_ARGS__, cita_input_info)

int cita_elem_resize(CITA_INDEX_TYPE index, size_t size);

void cita_inc_event_counter()
{
	// Update the per-table event counter
	ct->event_counter++;
	#ifdef CITA_TIME_IS_COUNTER
	ct->timestamp = ct->event_counter;
	#endif
}

CITA_ADDR_TYPE cita_align_up(CITA_ADDR_TYPE addr)
{
	return (addr+CITA_ALIGN-1 + CITA_PADDING) & ~(CITA_ALIGN-1);
}

int cita_size_fits(const char *func, CITA_ADDR_TYPE addr, size_t size)
{
	// Check that a buffer, its padding and the alignment of the next buffer can be represented as addresses
	CITA_ADDR_TYPE addr_max = (CITA_ADDR_TYPE) -1 - CITA_PADDING - (CITA_ALIGN-1);
	if (addr <= addr_max && size <= (size_t) (addr_max - addr))
		return 1;

	CITA_REPORT_INFO("%s(): %zd bytes starting from %#zx would overflow the address type", func, size, (uintptr_t) addr);
	return 0;
}

int cita_free_space_after(CITA_INDEX_TYPE index, CITA_ADDR_TYPE *addr, CITA_ADDR_TYPE *addr_end)
{
	// Find the reusable free space between an element and the next one
	cita_elem_t *el = &ct->elem[index];
	if (el->next_index == 0)
		return 0;

	*addr = cita_align_up(el->addr_end);
	*addr_end = ct->elem[el->next_index].addr;
	return *addr < *addr_end;
}

void cita_erase_mem_range(CITA_ADDR_TYPE addr, CITA_ADDR_TYPE addr_end)
{
	// Erase unused bytes with the pattern without going past the end of the memory
	#ifdef CITA_FREE_PATTERN
	if (addr_end > CITA_MEM_END)
		addr_end = CITA_MEM_END;
	if (addr < addr_end)
		memset(CITA_PTR(addr), CITA_FREE_PATTERN, addr_end - addr);
	#else
	(void) addr;
	(void) addr_end;
	#endif
}

#ifdef CITA_GAP_LINKS
#ifndef CITA_GAP_LINK_SCALE
  #ifdef CITA_MAP_SCALE
    #define CITA_GAP_LINK_SCALE CITA_MAP_SCALE
  #else
    #define CITA_GAP_LINK_SCALE 16
  #endif
#endif

int cita_gap_is_boundary(CITA_INDEX_TYPE index)
{
	// Treat actual free spaces as gap boundaries
	CITA_ADDR_TYPE addr, addr_end;
	if (cita_free_space_after(index, &addr, &addr_end))
		return 1;

	// Treat packed links that cross fake-gap cells as zero-byte boundaries
	cita_elem_t *el = &ct->elem[index];
	return el->next_index && (el->addr - CITA_MEM_START) >> CITA_GAP_LINK_SCALE != (addr_end - CITA_MEM_START) >> CITA_GAP_LINK_SCALE;
}

CITA_INDEX_TYPE cita_gap_span_start(CITA_INDEX_TYPE index)
{
	// Find the first entry after the previous real or fake gap boundary
	while (index && !cita_gap_is_boundary(ct->elem[index].prev_index))
		index = ct->elem[index].prev_index;
	return index;
}

CITA_INDEX_TYPE cita_gap_span_end(CITA_INDEX_TYPE index)
{
	// Find the last entry before the next real or fake gap boundary
	while (ct->elem[index].next_index && !cita_gap_is_boundary(index))
		index = ct->elem[index].next_index;
	return index;
}

void cita_gap_rebuild_span(CITA_INDEX_TYPE index)
{
	// Rebuild the gap links of every entry of the span that contains this element
	CITA_INDEX_TYPE start = cita_gap_span_start(index), end = cita_gap_span_end(index);
	for (index = start; ; index = ct->elem[index].next_index)
	{
		ct->elem[index].prev_gap_index = start;
		ct->elem[index].next_gap_index = end;
		if (index == end)
			break;
	}
}
#endif

CITA_INDEX_TYPE cita_gap_from(CITA_INDEX_TYPE index)
{
	// Skip to the first element from this one that may be followed by a free space
	#ifdef CITA_GAP_LINKS
	return ct->elem[index].next_gap_index;
	#else
	return index;
	#endif
}

CITA_INDEX_TYPE cita_gap_next(CITA_INDEX_TYPE index)
{
	// Skip to the next element that may be followed by a free space
	index = ct->elem[index].next_index;
	return index ? cita_gap_from(index) : NAI;
}

#ifdef CITA_MAP_SCALE
size_t cita_map_cell(CITA_ADDR_TYPE addr)
{
	return (addr - CITA_MEM_START) >> CITA_MAP_SCALE;
}

size_t cita_map_count_for(CITA_ADDR_TYPE mem_end)
{
	// Compute how many cells are needed to cover the memory up to an address
	return (size_t) ((mem_end - CITA_MEM_START + CITA_MAP_CELL_SIZE-1) >> CITA_MAP_SCALE);
}

CITA_ADDR_TYPE cita_map_cell_addr(size_t im)
{
	return CITA_MEM_START + ((CITA_ADDR_TYPE) im << CITA_MAP_SCALE);
}

CITA_MAPSIZE_TYPE cita_map_space_value(CITA_ADDR_TYPE size)
{
	// Convert byte sizes to aligned map units and cap the result
	CITA_ADDR_TYPE value = size / CITA_ALIGN;
	if (size && value == 0)
		value = 1;
	return value > CITA_MAP_SPACE_MAX ? CITA_MAP_SPACE_MAX : (CITA_MAPSIZE_TYPE) value;
}

void cita_map_mark(CITA_ADDR_TYPE addr, CITA_ADDR_TYPE addr_end)
{
	// Extend the range of addresses whose map cells must be rebuilt
	if (addr < ct->map_dirty_start)
		ct->map_dirty_start = addr;
	if (addr_end > ct->map_dirty_end)
		ct->map_dirty_end = addr_end;
}

void cita_map_set_count(size_t new_count)
{
	// Initialise the added cells and have them filled by the next rebuild
	cita_map_cell_t *map = CITA_PTR(ct->elem[2].addr);
	for (size_t im = ct->map_count; im < new_count; im++)
		map[im] = (cita_map_cell_t) {NAI, 0};
	cita_map_mark(cita_map_cell_addr(ct->map_count), CITA_MEM_END);
	ct->map_count = new_count;
}

void cita_map_ensure_capacity()
{
	if (ct == NULL || ct->map_count == 0 || ct->map_resizing)
		return;

	while (ct->map_count < CITA_MAP_COUNT_MIN)
	{
		size_t new_count = ct->map_count, max_count = CITA_MAP_INDEX_NAI;
		if (CITA_MAP_COUNT_MIN > max_count)
		{
			CITA_REPORT_INFO("cita_map_ensure_capacity(): map needs %zd cells but CITA_MAPINDEX_TYPE can only index %zd cells", (size_t) CITA_MAP_COUNT_MIN, max_count);
			return;
		}

		// Double the map until it covers the whole memory
		while (new_count < CITA_MAP_COUNT_MIN)
			new_count = new_count > max_count / 2 ? max_count : new_count * 2;

		ct->map_resizing = 1;
		int ret = cita_elem_resize(2, new_count * sizeof(cita_map_cell_t));
		ct->map_resizing = 0;
		if (ret == 0)
		{
			CITA_REPORT_INFO("cita_map_ensure_capacity(): failed to enlarge map from %zd to %zd cells", ct->map_count, new_count);
			return;
		}
		cita_map_set_count(new_count);
	}
}
#endif

CITA_INDEX_TYPE cita_find_elem_at(CITA_ADDR_TYPE addr)
{
	CITA_INDEX_TYPE index = 0;

	#ifdef CITA_MAP_SCALE
	// Start from the nearest element that the map knows of, stale cells only make the search start from further away
	if (ct->map_count)
	{
		cita_map_cell_t *map = CITA_PTR(ct->elem[2].addr);
		size_t im = cita_map_cell(addr);
		if (im >= ct->map_count)
			im = ct->map_count - 1;
		while (im && (map[im].index >= ct->elem_count || ct->elem[map[im].index].next_index == NAI))
			im--;
		index = im ? map[im].index : 0;
	}
	#endif

	// Move to the last element that starts at or before the address
	while (ct->elem[index].addr > addr)
		index = ct->elem[index].prev_index;
	while (ct->elem[index].next_index && ct->elem[ct->elem[index].next_index].addr <= addr)
		index = ct->elem[index].next_index;

	return index;
}

#ifdef CITA_MAP_SCALE
void cita_map_rebuild()
{
	// Turn the dirty address range into a range of cells
	if (ct->map_count == 0 || ct->map_dirty_start >= ct->map_dirty_end)
		return;
	size_t im0 = cita_map_cell(ct->map_dirty_start), im1 = cita_map_cell(ct->map_dirty_end-1);
	if (im1 >= ct->map_count)
		im1 = ct->map_count - 1;
	ct->map_dirty_start = (CITA_ADDR_TYPE) -1;
	ct->map_dirty_end = 0;
	if (im0 > im1)
		return;

	// Find where to start before changing the cells
	cita_map_cell_t *map = CITA_PTR(ct->elem[2].addr);
	CITA_INDEX_TYPE start = cita_find_elem_at(cita_map_cell_addr(im0)), index = start ? start : ct->elem[0].next_index;
	for (size_t im = im0; im <= im1; im++)
	{
		// Write the first buffer that overlaps this cell, except for the table and the map, the first cell always has the base
		while (index && (index <= 2 || cita_map_cell(ct->elem[index].addr_end-1) < im))
			index = ct->elem[index].next_index;
		map[im].index = im == 0 ? 0 : index && cita_map_cell(ct->elem[index].addr) <= im ? index : NAI;
		map[im].free_space = 0;
	}

	// Write the size of the largest free space that overlaps each cell
	for (index = cita_gap_from(start); index != NAI && cita_map_cell(ct->elem[index].addr_end) <= im1; index = cita_gap_next(index))
	{
		CITA_ADDR_TYPE addr, addr_end;
		if (cita_free_space_after(index, &addr, &addr_end))
			for (size_t im = cita_map_cell(addr) > im0 ? cita_map_cell(addr) : im0; im <= im1 && im <= cita_map_cell(addr_end-1); im++)
				if (map[im].free_space < cita_map_space_value(addr_end - addr))
					map[im].free_space = cita_map_space_value(addr_end - addr);
	}
}
#endif

void cita_map_update()
{
	#ifdef CITA_MAP_SCALE
	// Have the map cover the whole memory and rebuild the cells that changed
	cita_map_ensure_capacity();
	cita_map_rebuild();
	#endif
}

void cita_gap_refresh(CITA_INDEX_TYPE index)
{
	#ifdef CITA_GAP_LINKS
	// Rebuild the gap links on both sides of the end of an element
	cita_gap_rebuild_span(index);
	if (cita_gap_is_boundary(index))
		cita_gap_rebuild_span(ct->elem[index].next_index);
	#else
	(void) index;
	#endif
}

void cita_elem_mark(CITA_INDEX_TYPE index)
{
	#ifdef CITA_MAP_SCALE
	// Mark the cells of an element and of the free spaces on both sides of it
	cita_elem_t *el = &ct->elem[index];
	cita_map_mark(ct->elem[el->prev_index].addr_end, el->next_index ? ct->elem[el->next_index].addr : el->addr_end);
	#else
	(void) index;
	#endif
}

void cita_elem_set_range(CITA_INDEX_TYPE index, CITA_ADDR_TYPE addr, size_t size)
{
	// Set the addresses of an element and the map cells that it covers
	cita_elem_t *el = &ct->elem[index];
	el->addr = addr;
	el->addr_end = addr + size;
	#ifdef CITA_MAP_SCALE
	el->map_start = cita_map_cell(el->addr);
	el->map_end = cita_map_cell(el->addr_end-1);
	#endif
}

void cita_elem_link(CITA_INDEX_TYPE index, CITA_INDEX_TYPE prev_index, CITA_ADDR_TYPE addr, size_t size)
{
	// Insert an element in the chain right after another one
	cita_elem_t *el = &ct->elem[index];
	cita_elem_set_range(index, addr, size);
	el->prev_index = prev_index;
	el->next_index = ct->elem[prev_index].next_index;
	ct->elem[el->prev_index].next_index = index;
	ct->elem[el->next_index].prev_index = index;
	cita_gap_refresh(index);
	cita_gap_refresh(prev_index);
	cita_elem_mark(index);
}

void cita_elem_unlink(CITA_INDEX_TYPE index)
{
	// Remove an element from the chain
	cita_elem_t *el = &ct->elem[index];
	cita_elem_mark(index);
	ct->elem[el->prev_index].next_index = el->next_index;
	ct->elem[el->next_index].prev_index = el->prev_index;
	cita_gap_refresh(el->prev_index);
}

void cita_elem_make_available(CITA_INDEX_TYPE index)
{
	// Turn an unlinked element into the first available one
	cita_elem_t *el = &ct->elem[index];
	el->addr = el->addr_end = 0;
	el->next_index = NAI;
	el->prev_index = ct->available_index;
	ct->available_index = index;
	#ifdef CITA_GAP_LINKS
	el->prev_gap_index = el->next_gap_index = NAI;
	#endif
	#ifdef CITA_MAP_SCALE
	el->map_start = CITA_MAP_INDEX_NAI;
	el->map_end = 0;
	#endif
	#ifndef CITA_EXCL_TIME
	el->extra.time_modified = ct->timestamp;
	#endif
}

void cita_elem_init_extra(CITA_INDEX_TYPE index, const char *info)
{
	cita_elem_t *el = &ct->elem[index];
	(void) el;
	(void) info;
	#ifndef CITA_EXCL_TIME
	el->extra.time_created = el->extra.time_modified = ct->timestamp;
	#endif
	#ifdef CITA_ALWAYS_CHECK_LINKS
	el->extra.link = 0;
	#endif
	#if CITA_INFO_LEN > 0
	// Store the allocation info and clear unused bytes
	strncpy(el->extra.info, info ? info : "", sizeof(el->extra.info));
	#endif
}

void cita_enlarge_memory(CITA_ADDR_TYPE req)
{
	CITA_ADDR_TYPE old_end = CITA_MEM_END;
	if (req <= old_end)
		return;

	CITA_MEM_ENLARGE(req)

	// Report failure to enlarge by enough
	if (req > CITA_MEM_END)
		CITA_REPORT_INFO("cita_enlarge_memory(): requested increase from %#zx (%.1f MB) to at least %#zx (%.1f MB) but the memory can only be enlarged to %#zx (%.1f MB)", (uintptr_t) old_end, old_end/1048576., (uintptr_t) req, req/1048576., (uintptr_t) CITA_MEM_END, CITA_MEM_END/1048576.);

	// Erase the new range and have the map cover it
	cita_erase_mem_range(old_end, CITA_MEM_END);
	#ifdef CITA_MAP_SCALE
	cita_map_ensure_capacity();
	#endif
}

void cita_check_links(const char *func, int line)
{
	#ifdef CITA_ALWAYS_CHECK_LINKS
	CITA_INDEX_TYPE ir;

	// Go through each link to make sure they point to each other
	for (ir=0; ir < ct->elem_count; ir++)
		if (ct->elem[ir].next_index != NAI)
		{
			if (ct->elem[ct->elem[ir].next_index].prev_index != ir)
				CITA_REPORT_INFO("cita_check_links(%s:%d) elem[%d].next_index = %d but elem[%d].prev_index = %d", func, line, ir, ct->elem[ir].next_index, ct->elem[ir].next_index, ct->elem[ct->elem[ir].next_index].prev_index);

			if (ct->elem[ct->elem[ir].prev_index].next_index != ir)
				CITA_REPORT_INFO("cita_check_links(%s:%d) elem[%d].prev_index = %d but elem[%d].next_index = %d", func, line, ir, ct->elem[ir].prev_index, ct->elem[ir].prev_index, ct->elem[ct->elem[ir].prev_index].next_index);
		}

	// Go through the chain and mark each element
	for (ir=0; ct->elem[ir].extra.link == 0; ir = ct->elem[ir].next_index)
		ct->elem[ir].extra.link++;

	// Go through each element to see if any weren't marked
	int unmarked_count = 0;
	for (ir=0; ir < ct->elem_count; ir++)
	{
		if (ct->elem[ir].next_index != NAI && ct->elem[ir].extra.link != 1)
		{
			unmarked_count++;
			CITA_PRINT("cita_check_links(): elem[%d] is unlinked, prev %d next %d", ir, ct->elem[ir].prev_index, ct->elem[ir].next_index);
		}
		ct->elem[ir].extra.link = 0;
	}

	#ifdef CITA_GAP_LINKS
	// Go through each linked element to validate gap-run hints
	int gap_error_count = 0;
	for (ir=0; ir < ct->elem_count; ir++)
		if (ct->elem[ir].next_index != NAI)
		{
			CITA_INDEX_TYPE expected_prev_gap_index = cita_gap_span_start((CITA_INDEX_TYPE) ir);
			CITA_INDEX_TYPE expected_next_gap_index = cita_gap_span_end((CITA_INDEX_TYPE) ir);

			if (ct->elem[ir].prev_gap_index != expected_prev_gap_index || ct->elem[ir].next_gap_index != expected_next_gap_index)
			{
				gap_error_count++;
				CITA_PRINT("cita_check_links(): elem[%d] gap links are prev %llu next %llu but expected prev %llu next %llu", ir, (unsigned long long) ct->elem[ir].prev_gap_index, (unsigned long long) ct->elem[ir].next_gap_index, (unsigned long long) expected_prev_gap_index, (unsigned long long) expected_next_gap_index);
			}
		}

	// Report gap-owner link anomalies
	if (gap_error_count)
		CITA_REPORT_INFO("cita_check_links(%s:%d) found %d gap-owner link errors", func, line, gap_error_count);
	#endif

	// Report anomalies
	if (unmarked_count)
		CITA_REPORT_INFO("cita_check_links(%s:%d) found %d unlinked elements", func, line, unmarked_count);
	#else
	(void) func;
	(void) line;
	#endif
}

CITA_INDEX_TYPE cita_find_free_space(CITA_ADDR_TYPE required_space)
{
	CITA_INDEX_TYPE index;
	CITA_ADDR_TYPE addr, addr_end;

	#ifdef CITA_MAP_SCALE
	// Include any space that was just freed by moving the table
	cita_map_update();
	if (ct->map_count == 0)
		return NAI;

	// Go through the free spaces of the map cells that have one that may be large enough
	cita_map_cell_t *map = CITA_PTR(ct->elem[2].addr);
	CITA_MAPSIZE_TYPE required_value = cita_map_space_value(required_space);
	for (size_t im = 0; im < ct->map_count; im++)
		if (map[im].free_space >= required_value)
			for (index = cita_gap_from(cita_find_elem_at(cita_map_cell_addr(im))); index != NAI && cita_map_cell(ct->elem[index].addr_end) <= im; index = cita_gap_next(index))
				if (cita_free_space_after(index, &addr, &addr_end) && addr_end - addr >= required_space)
					return index;
	#else
	// Go through all the free spaces
	for (index = cita_gap_from(0); index != NAI; index = cita_gap_next(index))
		if (cita_free_space_after(index, &addr, &addr_end) && addr_end - addr >= required_space)
			return index;
	#endif

	return NAI;
}

void cita_elem_free(CITA_INDEX_TYPE index)
{
	cita_check_links(__func__, __LINE__);
	cita_erase_mem_range(ct->elem[index].addr, ct->elem[index].addr_end);
	cita_elem_unlink(index);
	cita_elem_make_available(index);
	cita_check_links(__func__, __LINE__);
}

CITA_INDEX_TYPE cita_elem_alloc(size_t size)
{
	cita_check_links(__func__, __LINE__);
	if (!cita_size_fits(__func__, CITA_MEM_START, size))
		return NAI;

	// Count up to 3 elements that can still be used, because moving the table and the map also takes some
	size_t spare = ct->elem_as - ct->elem_count;
	for (CITA_INDEX_TYPE i = ct->available_index; i != NAI && spare < 3; i = ct->elem[i].prev_index)
		spare++;

	// Enlarge the table before running out of elements
	if (spare < 3 && ct->elem_as < NAI && !ct->table_resizing)
	{
		size_t new_as = ct->elem_as > NAI / 2 ? NAI : ct->elem_as * 2;
		ct->table_resizing = 1;
		int ret = cita_elem_resize(1, new_as * sizeof(cita_elem_t));
		ct->table_resizing = 0;
		if (ret == 0)
		{
			CITA_REPORT_INFO("cita_elem_alloc(%zd): failed to enlarge the allocation table from %zd to %zd elements", size, ct->elem_as, new_as);
			return NAI;
		}
		ct->elem_as = new_as;
	}

	// Get an available element or a new one
	if (ct->available_index == NAI && ct->elem_count < ct->elem_as)
		cita_elem_make_available(ct->elem_count++);
	CITA_INDEX_TYPE index = ct->available_index;
	if (index == NAI)
	{
		CITA_REPORT_INFO("cita_elem_alloc(%zd): the number of elements in the table has reached the maximum. Use a larger index type", size);
		return NAI;
	}
	ct->available_index = ct->elem[index].prev_index;

	// Find the element that comes before a large enough free space or else use the last one
	CITA_INDEX_TYPE prev_index = cita_find_free_space(size + CITA_PADDING);
	if (prev_index == NAI)
		prev_index = ct->elem[0].prev_index;
	CITA_ADDR_TYPE addr = cita_align_up(ct->elem[prev_index].addr_end);
	if (!cita_size_fits(__func__, addr, size))
	{
		cita_elem_make_available(index);
		return NAI;
	}

	cita_elem_init_extra(index, cita_input_info);
	cita_elem_link(index, prev_index, addr, size);

	// Enlarge the memory if the buffer goes past its end
	cita_enlarge_memory(ct->elem[index].addr_end);
	if (ct->elem[index].addr_end > CITA_MEM_END)
	{
		cita_elem_free(index);
		return NAI;
	}

	cita_check_links(__func__, __LINE__);
	return index;
}

void cita_elem_move(CITA_INDEX_TYPE index, CITA_INDEX_TYPE new_index)
{
	// Copy the buffer of an element to the newly allocated buffer of another one
	cita_elem_t el = ct->elem[index], new_el = ct->elem[new_index];
	size_t size = el.addr_end - el.addr, new_size = new_el.addr_end - new_el.addr;
	memcpy(CITA_PTR(new_el.addr), CITA_PTR(el.addr), size < new_size ? size : new_size);

	// Use the new table if it's the table that is being moved
	if (index == 1)
		ct->elem = CITA_PTR(new_el.addr);

	// Take the element out of its old place then have it replace the new element
	cita_erase_mem_range(el.addr, el.addr_end);
	cita_elem_unlink(index);
	CITA_INDEX_TYPE prev_index = ct->elem[new_index].prev_index;
	cita_elem_unlink(new_index);
	cita_elem_make_available(new_index);
	cita_elem_link(index, prev_index, new_el.addr, new_size);
	#ifndef CITA_EXCL_TIME
	ct->elem[index].extra.time_modified = ct->timestamp;
	#endif
}

int cita_elem_resize(CITA_INDEX_TYPE index, size_t size)
{
	cita_check_links(__func__, __LINE__);
	if (!cita_size_fits(__func__, ct->elem[index].addr, size))
		return 0;

	// Enlarge the memory if the last buffer needs it, the map may then be moved after that buffer
	if (ct->elem[index].next_index == 0)
		cita_enlarge_memory(ct->elem[index].addr + size);

	// Check if there's enough room before the next buffer or the end of the memory
	cita_elem_t *el = &ct->elem[index];
	CITA_ADDR_TYPE room_end = el->next_index ? ct->elem[el->next_index].addr : CITA_MEM_END;
	if (room_end - el->addr >= size + CITA_PADDING)
	{
		// Mark the range before and after changing its end in case it's the last one
		cita_erase_mem_range(el->addr + size, el->addr_end);
		cita_elem_mark(index);
		cita_elem_set_range(index, el->addr, size);
		cita_elem_mark(index);
		cita_gap_refresh(index);
	}
	else
	{
		// Move to a new buffer
		CITA_INDEX_TYPE new_index = cita_elem_alloc(size);
		if (new_index == NAI)
			return 0;
		cita_elem_move(index, new_index);
	}

	cita_check_links(__func__, __LINE__);
	return 1;
}

#ifdef CITA_MAP_SCALE
CITA_ADDR_TYPE cita_find_payload_end_addr()
{
	// Find the highest used address while ignoring the map
	CITA_INDEX_TYPE index = ct->elem[0].prev_index;
	return ct->elem[index == 2 ? ct->elem[2].prev_index : index].addr_end;
}

CITA_ADDR_TYPE cita_map_end_after_payload(size_t *count)
{
	// Compute the size and end of a map placed after the payload, given that the map must also cover itself
	CITA_ADDR_TYPE map_end = cita_find_payload_end_addr(), map_start = cita_align_up(map_end);
	for (*count = 0; *count != cita_map_count_for(map_end); )
	{
		*count = cita_map_count_for(map_end);
		map_end = map_start + *count * sizeof(cita_map_cell_t);
	}
	return map_end;
}

void cita_shrink_map()
{
	// Stop if the map is already compact enough
	size_t new_count;
	cita_map_end_after_payload(&new_count);
	if (new_count >= ct->map_count && ct->elem[0].prev_index != 2)
		return;

	// Allocate a lower replacement for the map
	ct->map_resizing = 1;
	CITA_INDEX_TYPE new_index = cita_elem_alloc(new_count * sizeof(cita_map_cell_t));
	if (new_index == NAI)
	{
		CITA_REPORT_INFO("cita_shrink_map(): failed to move map from %zd to %zd cells", ct->map_count, new_count);
	}
	else if (ct->elem[new_index].addr > ct->elem[2].addr)
		cita_elem_free(new_index);
	else
	{
		// Use the replacement
		if (ct->map_count > new_count)
			ct->map_count = new_count;
		cita_elem_move(2, new_index);
		cita_map_set_count(new_count);
	}
	ct->map_resizing = 0;
	cita_map_rebuild();
}
#endif

CITA_ADDR_TYPE cita_recoverable_end(CITA_ADDR_TYPE used_end, CITA_ADDR_TYPE recover_min, int align_bits)
{
	// Round up the end of the used memory and only use it if enough memory can be recovered
	CITA_ADDR_TYPE align_mask = ((CITA_ADDR_TYPE) 1 << align_bits) - 1;
	CITA_ADDR_TYPE new_end = (used_end + align_mask) & ~align_mask;
	return CITA_MEM_END > new_end && CITA_MEM_END - new_end >= recover_min ? new_end : CITA_MEM_END;
}

CITA_ADDR_TYPE cita_shrink_new_end(CITA_ADDR_TYPE recover_min, int align_bits)
{
	#ifdef CITA_MAP_SCALE
	// Shrink the map first but only if enough memory could be recovered by doing so
	size_t count;
	CITA_ADDR_TYPE used_end = ct->elem[0].prev_index == 2 ? cita_map_end_after_payload(&count) : cita_find_end_addr();
	if (cita_recoverable_end(used_end, recover_min, align_bits) == CITA_MEM_END)
		return CITA_MEM_END;
	cita_shrink_map();
	#endif

	return cita_recoverable_end(cita_find_end_addr(), recover_min, align_bits);
}

void cita_shrink_memory()
{
	#ifdef CITA_MEM_SHRINK
	// Avoid recursive shrink attempts while shrinking the map
	if (ct->shrink_in_progress)
		return;

	ct->shrink_in_progress = 1;
	CITA_MEM_SHRINK()
	ct->shrink_in_progress = 0;

	#ifdef CITA_MAP_SCALE
	cita_map_rebuild();
	#endif
	#endif
}

CITA_INDEX_TYPE cita_table_find_buffer(CITA_ADDR_TYPE addr, const int start_only)
{
	// Basic address checks
	if (addr < CITA_MEM_START || addr >= CITA_MEM_END)
	{
		CITA_REPORT_INFO("cita_table_find_buffer(%#zx): pointer isn't a heap address, the heap goes from %#zx to %#zx", (uintptr_t) addr, (uintptr_t) CITA_MEM_START, (uintptr_t) CITA_MEM_END);
		return NAI;
	}

	// Check if the address is inside the closest buffer that starts before it
	CITA_INDEX_TYPE index = cita_find_elem_at(addr);
	cita_elem_t *el = &ct->elem[index];
	if (addr >= el->addr_end)
		return NAI;

	// Only accept the start of an actual buffer if needed
	if (start_only && (addr != el->addr || index == 0))
	{
		#if CITA_INFO_LEN > 0
		CITA_REPORT_INFO("cita_table_find_buffer(%#zx): pointer points to inside the buffer starting %zd (%#zx) bytes earlier at %#zx. Buffer is up to %zd (%#zx) bytes large and has this info: \"%.*s\"", (uintptr_t) addr, (uintptr_t) addr-el->addr, (uintptr_t) addr-el->addr, (uintptr_t) el->addr, (uintptr_t) el->addr_end-el->addr, (uintptr_t) el->addr_end-el->addr, (int) sizeof(el->extra.info), el->extra.info);
		#else
		CITA_REPORT_INFO("cita_table_find_buffer(%#zx): pointer points to inside the buffer starting %zd (%#zx) bytes earlier at %#zx. Buffer is up to %zd (%#zx) bytes large", (uintptr_t) addr, (uintptr_t) addr-el->addr, (uintptr_t) addr-el->addr, (uintptr_t) el->addr, (uintptr_t) el->addr_end-el->addr, (uintptr_t) el->addr_end-el->addr);
		#endif
		return NAI;
	}

	return index;
}

void cita_version_add(int *iv, const char *name, size_t size)
{
	// Append a line with the size of a type of table field
	char *s = &ct->cita_version[*iv];
	while (*name)
		*s++ = *name++;
	for (size_t div = size >= 100 ? 100 : size >= 10 ? 10 : 1; div; div /= 10)
		*s++ = '0' + size / div % 10;
	*s = '\0';
	*iv = s - ct->cita_version;
}

void cita_table_init()
{
	if (ct)
		return;

	// Obtain enough memory for the header and initial entries before writing them
	size_t initial_size = sizeof(cita_table_t) + CITA_ALIGN - 1 + CITA_PADDING + sizeof(cita_elem_t) * CITA_INIT_ELEM_AS;
	if (!cita_size_fits(__func__, CITA_MEM_START, initial_size))
		return;
	cita_enlarge_memory(CITA_MEM_START + initial_size);
	if (CITA_MEM_END < CITA_MEM_START || (size_t) (CITA_MEM_END - CITA_MEM_START) < initial_size)
	{
		CITA_REPORT_INFO("cita_table_init(): initial table needs %zd bytes but memory from %#zx to %#zx is too small", initial_size, (uintptr_t) CITA_MEM_START, (uintptr_t) CITA_MEM_END);
		return;
	}

	// Erase whole heap
	cita_erase_mem_range(CITA_MEM_START, CITA_MEM_END);

	// Allocate and initialise the table structure
	ct = CITA_PTR(CITA_MEM_START);
	ct->available_index = NAI;
	ct->event_counter = -1;
	ct->shrink_in_progress = 0;
	ct->table_resizing = 0;
	#ifdef CITA_MAP_SCALE
	ct->map_resizing = 0;
	ct->map_count = 0;
	ct->map_dirty_start = (CITA_ADDR_TYPE) -1;
	ct->map_dirty_end = 0;
	#endif
	cita_inc_event_counter();

	// Write signature and version so the host knows it's CIT Alloc and can parse the table
	int iv = 0;
	memcpy(ct->cita_signature, "CITA", 4);
	ct->version_offset = ct->cita_version - ct->cita_signature;
	cita_version_add(&iv, "CITA 1.0\nAddress ", sizeof(CITA_ADDR_TYPE));
	cita_version_add(&iv, "\nIndex ", sizeof(CITA_INDEX_TYPE));
	#ifdef CITA_GAP_LINKS
	cita_version_add(&iv, "\nGap index ", sizeof(ct->elem->prev_gap_index));
	#endif
	#ifdef CITA_MAP_SCALE
	cita_version_add(&iv, "\nMap index ", sizeof(ct->elem->map_start));
	cita_version_add(&iv, "\nMap space ", sizeof(CITA_MAPSIZE_TYPE));
	#endif
	#ifndef CITA_EXCL_TIME
	cita_version_add(&iv, "\nTime ", sizeof(ct->elem->extra.time_created));
	#endif
	#ifdef CITA_ALWAYS_CHECK_LINKS
	cita_version_add(&iv, "\nLink ", sizeof(ct->elem->extra.link));
	#endif
	#if CITA_INFO_LEN > 0
	cita_version_add(&iv, "\nInfo ", sizeof(ct->elem->extra.info));
	#endif

	// Place the table after the part of the structure that is used
	size_t cita_table_size = (size_t) ct->version_offset + iv + 1;
	ct->elem = CITA_PTR(cita_align_up(CITA_ADDR(ct) + cita_table_size));
	ct->elem_count = 1;
	ct->elem_as = CITA_INIT_ELEM_AS;

	// Add elem 0 that represents the start of the memory and the table structure that never moves
	cita_elem_set_range(0, CITA_ADDR(ct), cita_table_size);
	ct->elem[0].prev_index = ct->elem[0].next_index = 0;
	cita_elem_init_extra(0, "CITA base");
	cita_gap_refresh(0);

	// Add elem 1 which will always be the table
	char *orig_info = cita_input_info;
	cita_input_info = "CITA table";
	cita_elem_alloc(ct->elem_as * sizeof(cita_elem_t));

	#ifdef CITA_MAP_SCALE
	// Add elem 2 which will always be the map
	cita_input_info = "CITA map";
	size_t map_count = CITA_MAP_COUNT_MIN;
	cita_elem_alloc(map_count * sizeof(cita_map_cell_t));
	cita_map_set_count(map_count);
	#endif
	cita_input_info = orig_info;
	cita_map_update();
}

int cita_start()
{
	// Make sure that there is a table and count the operation, cita_table_init() reports any failure
	cita_table_init();
	if (ct)
		cita_inc_event_counter();
	return ct != NULL;
}

void cita_free(void *ptr)
{
	if (ptr == NULL || !cita_start())
		return;

	// If the buffer isn't found there's something wrong
	CITA_ADDR_TYPE addr = CITA_ADDR(ptr);
	CITA_INDEX_TYPE index = cita_table_find_buffer(addr, 1);
	if (index == NAI)
	{
		CITA_REPORT_INFO("cita_free(%#zx): buffer not found", (uintptr_t) addr);
		return;
	}

	cita_elem_free(index);
	cita_map_update();
	cita_shrink_memory();
}

void *cita_malloc(size_t size)
{
	if (!cita_start())
		return NULL;

	// Check valid size
	if (size == 0)
	{
		CITA_REPORT_INFO("cita_malloc(%zd). Zero byte size requested", size);
		size = 1;
	}

	CITA_INDEX_TYPE index = cita_elem_alloc(size);
	cita_map_update();
	return index == NAI ? NULL : CITA_PTR(ct->elem[index].addr);
}

void *cita_calloc(size_t nmemb, size_t size)
{
	// Reject multiplication overflow before calculating the allocation size
	if (size != 0 && nmemb > SIZE_MAX / size)
	{
		CITA_REPORT_INFO("cita_calloc(%zd, %zd): element count times element size overflows size_t", nmemb, size);
		return NULL;
	}

	// Clear only successfully allocated memory
	void *ptr = cita_malloc(nmemb * size);
	if (ptr != NULL)
		memset(ptr, 0, nmemb * size);
	return ptr;
}

void *cita_realloc(void *ptr, size_t size)
{
	if (ptr == NULL)
		return cita_malloc(size);
	if (size == 0)
	{
		cita_free(ptr);
		return NULL;
	}
	if (!cita_start())
		return NULL;

	// Find the table index of the buffer
	CITA_ADDR_TYPE addr = CITA_ADDR(ptr);
	CITA_INDEX_TYPE index = cita_table_find_buffer(addr, 1);
	if (index == NAI)
	{
		CITA_REPORT_INFO("cita_realloc(%#zx, %zd): buffer not found", (uintptr_t) addr, size);
		return NULL;
	}

	int ret = cita_elem_resize(index, size);
	cita_map_update();
	if (ret == 0)
		return NULL;
	cita_shrink_memory();
	return CITA_PTR(ct->elem[index].addr);
}

CITA_ADDR_TYPE cita_find_end_addr()
{
	return ct->elem[ ct->elem[0].prev_index ].addr_end;
}
#endif // CITA_IMPLEMENTATION
