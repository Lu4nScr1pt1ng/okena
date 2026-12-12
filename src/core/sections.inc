; Section collectors.
;
; An ELF executable built by fasm2 is laid out one segment after another, so
; code, read-only data and zero-initialised data cannot be interleaved in the
; source. Modules therefore write their constants inside "rodata ... end rodata"
; and their mutable state inside "bss ... end bss"; both blocks are collected
; into virtual areas and emitted once, at the end of main.asm, by rodata_emit
; and bss_emit. The BSS area is emitted as reserved bytes only, so it costs
; nothing in the file.

virtual at RODATA.base
	RODATA.buffer::
end virtual

; State a request or a turn of the loop reads (flags, list heads, counters,
; the clock: scalars of every file) goes in "hot ... end hot": collected at the
; start of the state, together, so that a request takes a few cache lines for
; it and not one each (scattered among tables, a request touched sixty).
virtual at BSS.base
	HOT.buffer::
end virtual

virtual at BSS.base + HOT.room
	BSS.buffer::
end virtual

macro rodata?
	virtual RODATA.buffer
end macro

macro end?.rodata?
	end virtual
end macro

macro bss?
	virtual BSS.buffer
end macro

macro end?.bss?
	end virtual
end macro

macro hot?
	virtual HOT.buffer
end macro

macro end?.hot?
	end virtual
end macro

macro rodata_emit
	align 64
	RODATA.base:
	virtual RODATA.buffer
		load RODATA.data:$-$$ from $$
	end virtual
	db RODATA.data
end macro

; With BSS_FIXED defined, the state is not the executable's: the program maps
; it there itself, as its first act (main.asm), so that it is reserved address
; space (MAP_NORESERVE) and not memory the kernel accounts for at exec.
macro bss_emit
	virtual HOT.buffer
		HOT.room := ($-$$ + 63) and not 63
	end virtual
	if defined BSS_FIXED
		BSS.base := BSS_FIXED
		virtual BSS.buffer
			BSS.size = $-BSS.base
		end virtual
	else
		align 4096
		BSS.base:
		virtual BSS.buffer
			BSS.size = $-BSS.base
		end virtual
		rb BSS.size
	end if
end macro

; Read-only string with a "<name>.len" constant next to it.
macro cstring name*, text&
	rodata
		name = $
		db text
		name.len = $ - name
	end rodata
end macro
