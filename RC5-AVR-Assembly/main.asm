.include "m32def.inc"

; ===== RC5 CONSTANTS =====
.equ    P16     = 0xB7E1     ; Magic constant P for 16-bit words
.equ    Q16     = 0x9E37     ; Magic constant Q for 16-bit words
.equ    ROUNDS  = 8          ; Number of encryption rounds
.equ    T       = 18         ; Size of S array = 2*(ROUNDS+1)
.equ    C       = 6          ; Key length in words

; ===== DATA SEGMENT =====
.dseg
.org 0x60
S:      .byte 36             ; Expanded key table (18 words × 2 bytes)
L:      .byte 12             ; Key array (6 words × 2 bytes)

; ===== CODE SEGMENT =====
.cseg
.org 0x0000
    rjmp MAIN               ; Reset vector → jump to MAIN

; ===== ORIGINAL KEY DATA (stored in Flash) =====
K_data:
    .db 0x01, 0x02, 0x03, 0x04, 0x05, 0x06
    .db 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C

; =========================================================
; Rotate Left (16-bit value in r25:r24 by r23 bits)
; =========================================================
RotL16:
    andi r23, 0x0F          ; Limit rotation to 0–15
    cpi  r23, 0
    breq RotL16_done        ; If 0 → no rotation

RotL16_loop:
    lsl  r24                ; Shift low byte left
    rol  r25                ; Rotate into high byte
    brcc RotL16_skip
    ori  r24, 0x01          ; Carry → bit0
RotL16_skip:
    dec  r23
    brne RotL16_loop
RotL16_done:
    ret

; =========================================================
; Rotate Right (16-bit value in r25:r24 by r23 bits)
; =========================================================
RotR16:
    andi r23, 0x0F
    cpi  r23, 0
    breq RotR16_done

RotR16_loop:
    bst  r24, 0             ; Save bit0
    lsr  r25                ; Shift high byte right
    ror  r24                ; Rotate into low byte
    brtc RotR16_skip
    ori  r25, 0x80          ; Restore MSB if needed
RotR16_skip:
    dec  r23
    brne RotR16_loop
RotR16_done:
    ret

; =========================================================
; Key Expansion (RC5 key schedule)
; Fills S[] using key K_data
; =========================================================
KeyExpansion:

    ; Load constant Q16 into r27:r26
    ldi r26, low(Q16)
    ldi r27, high(Q16)

    ; --- Copy key from Flash → L[] in SRAM ---
    ldi ZL, low(K_data<<1)
    ldi ZH, high(K_data<<1)
    ldi XL, low(L)
    ldi XH, high(L)

    ; Clear L[]
    ldi r20, 12
    clr r0
KX_zero:
    st X+, r0
    dec r20
    brne KX_zero

    ; Fill L[] (little-endian words)
    ldi XL, low(L)
    ldi XH, high(L)
    ldi r20, 6
KX_fill:
    lpm r17, Z+             ; High byte
    lpm r16, Z+             ; Low byte
    st X+, r16
    st X+, r17
    dec r20
    brne KX_fill

    ; --- Initialize S[0] = P16 ---
    ldi ZL, low(S)
    ldi ZH, high(S)
    ldi r16, low(P16)
    ldi r17, high(P16)
    st Z+, r16
    st Z+, r17

    ; --- Fill S[i] = S[i-1] + Q16 ---
    ldi r20, 17
KX_init:
    ld r16, -Z              ; Load previous word
    ld r17, -Z
    adiw Z, 2

    add r16, r26            ; Add Q16
    adc r17, r27

    st Z+, r16              ; Store new S[i]
    st Z+, r17
    dec r20
    brne KX_init

    ; --- Mixing phase (54 iterations) ---
    ldi r20, 54
    clr r18                 ; i index
    clr r19                 ; j index
    clr r16                 ; A = 0
    clr r17
    clr r22                 ; B = 0
    clr r23

KX_mix:
    ; ---- Update S[i] ----
    ldi ZL, low(S)
    ldi ZH, high(S)

    mov r0, r18             ; Offset = i * 2
    add ZL, r0
    add ZL, r0
    brcc KX_m1
    inc ZH
KX_m1:
    ld r2, Z+
    ld r3, Z+

    ; S[i] = (S[i] + A + B) <<< 3
    add r2, r16
    adc r3, r17
    add r2, r22
    adc r3, r23

    mov r24, r2
    mov r25, r3
    ldi r23, 3
    call RotL16

    st Z, r24
    sbiw ZL, 1
    st Z+, r24
    st Z+, r25

    mov r16, r24            ; A = S[i]
    mov r17, r25

    ; ---- Update L[j] ----
    ldi XL, low(L)
    ldi XH, high(L)

    mov r0, r19             ; Offset = j * 2
    add XL, r0
    add XL, r0
    brcc KX_m2
    inc XH
KX_m2:
    ld r2, X+
    ld r3, X+

    ; L[j] = (L[j] + A + B) <<< (A+B)
    add r2, r16
    adc r3, r17
    add r2, r22
    adc r3, r23

    mov r24, r2
    mov r25, r3
    mov r23, r16            ; rotation amount
    call RotL16

    st X, r24
    sbiw XL, 1
    st X+, r24
    st X+, r25

    mov r22, r24            ; B = L[j]
    mov r23, r25

    ; Update indices i, j
    inc r18
    cpi r18, 18
    brlt KX_j
    clr r18
KX_j:
    inc r19
    cpi r19, 6
    brlt KX_n
    clr r19
KX_n:
    dec r20
    brne KX_mix

    ret

; =========================================================
; ENCRYPT (RC5 block encryption)
; Input: A=r17:r16, B=r19:r18
; =========================================================
Encrypt:
    ldi ZL, low(S)
    ldi ZH, high(S)

    ; Initial whitening
    ld r0, Z+
    ld r1, Z+
    add r16, r0
    adc r17, r1

    ld r0, Z+
    ld r1, Z+
    add r18, r0
    adc r19, r1

    ldi r20, 1              ; round counter

EncL:
    ; A = ((A xor B) <<< B) + S[2i]
    mov r24, r16
    mov r25, r17
    eor r24, r18
    eor r25, r19
    mov r23, r18
    call RotL16

    ; Add S[2i]
    ldi ZL, low(S)
    ldi ZH, high(S)
    mov r0, r20
    add ZL, r0
    add ZL, r0
    add ZL, r0
    add ZL, r0
    brcc Enc_a1
    inc ZH
Enc_a1:
    ld r2, Z+
    ld r3, Z
    add r24, r2
    adc r25, r3

    mov r16, r24
    mov r17, r25

    ; B = ((B xor A) <<< A) + S[2i+1]
    mov r24, r18
    mov r25, r19
    eor r24, r16
    eor r25, r17
    mov r23, r16
    call RotL16

    ldi ZL, low(S)
    ldi ZH, high(S)
    mov r0, r20
    add ZL, r0
    add ZL, r0
    add ZL, r0
    add ZL, r0
    brcc Enc_b1
    inc ZH
Enc_b1:
    adiw ZL, 2
    ld r2, Z+
    ld r3, Z
    add r24, r2
    adc r25, r3

    mov r18, r24
    mov r19, r25

    inc r20
    cpi r20, 9              ; 8 rounds
    brne EncL
    ret

; =========================================================
; DECRYPT (RC5 block decryption)
; =========================================================
Decrypt:
    ldi r20, 8              ; start from last round

DecL:
    ; B = ((B - S[2i+1]) >>> A) xor A
    ldi ZL, low(S)
    ldi ZH, high(S)
    mov r0, r20
    add ZL, r0
    add ZL, r0
    add ZL, r0
    add ZL, r0
    brcc Dec_b1
    inc ZH
Dec_b1:
    adiw ZL, 2
    ld r2, Z+
    ld r3, Z

    sub r18, r2
    sbc r19, r3

    mov r24, r18
    mov r25, r19
    mov r23, r16
    call RotR16

    eor r24, r16
    eor r25, r17

    mov r18, r24
    mov r19, r25

    ; A = ((A - S[2i]) >>> B) xor B
    ldi ZL, low(S)
    ldi ZH, high(S)
    mov r0, r20
    add ZL, r0
    add ZL, r0
    add ZL, r0
    add ZL, r0
    brcc Dec_a1
    inc ZH
Dec_a1:
    ld r2, Z+
    ld r3, Z

    sub r16, r2
    sbc r17, r3

    mov r24, r16
    mov r25, r17
    mov r23, r18
    call RotR16

    eor r24, r18
    eor r25, r19

    mov r16, r24
    mov r17, r25

    dec r20
    brne DecL

    ; Final whitening
    ldi ZL, low(S)
    ldi ZH, high(S)

    ld r0, Z+
    ld r1, Z+
    sub r16, r0
    sbc r17, r1

    ld r0, Z+
    ld r1, Z+
    sub r18, r0
    sbc r19, r1

    ret

; =========================================================
; MAIN PROGRAM
; =========================================================
MAIN:
    ; Initialize stack pointer
    ldi r16, low(RAMEND)
    out SPL, r16
    ldi r16, high(RAMEND)
    out SPH, r16

    call KeyExpansion       ; Generate round keys

    ; Example plaintext block
    ldi r16, 0x34 
    ldi r17, 0x12
    ldi r18, 0x78
    ldi r19, 0x56 

    call Encrypt            ; Encrypt block
    call Decrypt            ; Decrypt back

FINISH:
    rjmp FINISH             ; Infinite loop