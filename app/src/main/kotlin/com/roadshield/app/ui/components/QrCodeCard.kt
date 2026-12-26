package com.roadshield.app.ui.components

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

private data class QrSpec(
    val version: Int,
    val dataCodewords: Int,
    val ecPerBlock: Int,
    val g1Blocks: Int,
    val g1Data: Int,
    val g2Blocks: Int,
    val g2Data: Int,
    val align: IntArray,
)

private val QR_SPECS =
    listOf(
        QrSpec(1, 16, 10, 1, 16, 0, 0, intArrayOf()),
        QrSpec(2, 28, 16, 1, 28, 0, 0, intArrayOf(6, 18)),
        QrSpec(3, 44, 26, 1, 44, 0, 0, intArrayOf(6, 22)),
        QrSpec(4, 64, 18, 2, 32, 0, 0, intArrayOf(6, 26)),
        QrSpec(5, 86, 24, 2, 43, 0, 0, intArrayOf(6, 30)),
        QrSpec(6, 108, 16, 4, 27, 0, 0, intArrayOf(6, 34)),
        QrSpec(7, 124, 18, 4, 31, 0, 0, intArrayOf(6, 22, 38)),
        QrSpec(8, 154, 22, 2, 38, 2, 39, intArrayOf(6, 24, 42)),
        QrSpec(9, 182, 22, 3, 36, 2, 37, intArrayOf(6, 26, 46)),
        QrSpec(10, 216, 26, 4, 43, 1, 44, intArrayOf(6, 28, 50)),
    )

private object QrEncoder {
    private val gfExp = IntArray(512)
    private val gfLog = IntArray(256)

    init {
        var x = 1
        for (i in 0 until 255) {
            gfExp[i] = x
            gfLog[x] = i
            x = x shl 1
            if ((x and 0x100) != 0) x = x xor 0x11d
        }
        for (i in 255 until 512) gfExp[i] = gfExp[i - 255]
    }

    private fun gfMul(a: Int, b: Int): Int = if (a == 0 || b == 0) 0 else gfExp[gfLog[a] + gfLog[b]]

    private fun rsGenerator(degree: Int): IntArray {
        var poly = intArrayOf(1)
        for (i in 0 until degree) {
            val next = IntArray(poly.size + 1)
            val root = gfExp[i]
            for (j in poly.indices) {
                next[j] = next[j] xor poly[j]
                next[j + 1] = next[j + 1] xor gfMul(poly[j], root)
            }
            poly = next
        }
        return poly
    }

    private fun rsRemainder(data: IntArray, ecLen: Int): IntArray {
        val gen = rsGenerator(ecLen)
        val rem = IntArray(ecLen)
        for (b in data) {
            val factor = b xor rem[0]
            System.arraycopy(rem, 1, rem, 0, ecLen - 1)
            rem[ecLen - 1] = 0
            if (factor != 0) {
                for (j in 0 until ecLen) rem[j] = rem[j] xor gfMul(gen[j + 1], factor)
            }
        }
        return rem
    }

    private fun pushBits(out: MutableList<Int>, value: Int, count: Int) {
        for (i in count - 1 downTo 0) out.add((value ushr i) and 1)
    }

    private fun bchFormat(bits5: Int): Int {
        var d = bits5 shl 10
        val g = 0x537
        for (i in 14 downTo 10) if (((d ushr i) and 1) != 0) d = d xor (g shl (i - 10))
        return ((bits5 shl 10) or d) xor 0x5412
    }

    private fun bchVersion(version: Int): Int {
        var d = version shl 12
        val g = 0x1f25
        for (i in 17 downTo 12) if (((d ushr i) and 1) != 0) d = d xor (g shl (i - 12))
        return (version shl 12) or d
    }

    fun encode(text: String): Array<BooleanArray>? {
        val bytes = text.toByteArray(Charsets.UTF_8)
        val spec = QR_SPECS.firstOrNull { bytes.size + (if (it.version <= 9) 2 else 3) <= it.dataCodewords } ?: return null
        val ccBits = if (spec.version <= 9) 8 else 16
        val bits = mutableListOf<Int>()
        pushBits(bits, 0b0100, 4)
        pushBits(bits, bytes.size, ccBits)
        for (b in bytes) pushBits(bits, b.toInt() and 0xFF, 8)
        val totalBits = spec.dataCodewords * 8
        pushBits(bits, 0, minOf(4, totalBits - bits.size))
        while (bits.size % 8 != 0) bits.add(0)

        val data = IntArray(spec.dataCodewords)
        var i = 0
        while (i * 8 < bits.size) {
            var v = 0
            for (b in 0 until 8) v = (v shl 1) or bits[i * 8 + b]
            data[i] = v
            i++
        }
        val pads = intArrayOf(0xec, 0x11)
        var pi = 0
        while (i < spec.dataCodewords) {
            data[i++] = pads[pi and 1]
            pi++
        }

        val dataBlocks = mutableListOf<IntArray>()
        val ecBlocks = mutableListOf<IntArray>()
        var off = 0
        repeat(spec.g1Blocks) {
            val blk = data.copyOfRange(off, off + spec.g1Data)
            off += spec.g1Data
            dataBlocks.add(blk)
            ecBlocks.add(rsRemainder(blk, spec.ecPerBlock))
        }
        repeat(spec.g2Blocks) {
            val blk = data.copyOfRange(off, off + spec.g2Data)
            off += spec.g2Data
            dataBlocks.add(blk)
            ecBlocks.add(rsRemainder(blk, spec.ecPerBlock))
        }

        val codewords = mutableListOf<Int>()
        val maxLen = maxOf(spec.g1Data, spec.g2Data)
        for (idx in 0 until maxLen) {
            for (blk in dataBlocks) if (idx < blk.size) codewords.add(blk[idx])
        }
        for (idx in 0 until spec.ecPerBlock) {
            for (blk in ecBlocks) codewords.add(blk[idx])
        }

        val size = 17 + spec.version * 4
        val modules = Array(size) { BooleanArray(size) }
        val reserved = Array(size) { BooleanArray(size) }

        fun setFixed(r: Int, c: Int, v: Boolean) {
            if (r in 0 until size && c in 0 until size) {
                modules[r][c] = v
                reserved[r][c] = true
            }
        }

        fun drawFinder(top: Int, left: Int) {
            for (dr in -1..7) {
                for (dc in -1..7) {
                    val inBorder = dr == -1 || dr == 7 || dc == -1 || dc == 7
                    val inOuter = dr == 0 || dr == 6 || dc == 0 || dc == 6
                    val inCore = dr in 2..4 && dc in 2..4
                    setFixed(top + dr, left + dc, !inBorder && (inOuter || inCore))
                }
            }
        }

        drawFinder(0, 0)
        drawFinder(0, size - 7)
        drawFinder(size - 7, 0)
        for (k in 8 until size - 8) {
            setFixed(6, k, k % 2 == 0)
            setFixed(k, 6, k % 2 == 0)
        }
        for (r0 in spec.align) {
            for (c0 in spec.align) {
                if (reserved[r0][c0]) continue
                for (dr in -2..2) {
                    for (dc in -2..2) {
                        setFixed(r0 + dr, c0 + dc, maxOf(kotlin.math.abs(dr), kotlin.math.abs(dc)) != 1)
                    }
                }
            }
        }
        for (k in 0..8) {
            if (k != 6) {
                reserved[8][k] = true
                reserved[k][8] = true
            }
        }
        for (k in 0..7) {
            reserved[8][size - 1 - k] = true
            reserved[size - 1 - k][8] = true
        }
        setFixed(size - 8, 8, true)

        if (spec.version >= 7) {
            val vb = bchVersion(spec.version)
            for (k in 0 until 18) {
                val bit = ((vb ushr k) and 1) == 1
                val a = k / 3
                val b = (k % 3) + size - 11
                setFixed(a, b, bit)
                setFixed(b, a, bit)
            }
        }

        val allBits = mutableListOf<Int>()
        for (cw in codewords) pushBits(allBits, cw, 8)
        var bi = 0
        var up = true
        var col = size - 1
        while (col >= 1) {
            if (col == 6) col--
            for (step in 0 until size) {
                val r = if (up) size - 1 - step else step
                for (dc in 0..1) {
                    val c = col - dc
                    if (!reserved[r][c]) {
                        val raw = if (bi < allBits.size) allBits[bi++] else 0
                        val masked = if ((r + c) % 2 == 0) raw xor 1 else raw
                        modules[r][c] = masked == 1
                    }
                }
            }
            up = !up
            col -= 2
        }

        val fmt = bchFormat(0b00_000)
        fun fmtBit(idx: Int) = ((fmt ushr idx) and 1) == 1
        for (k in 0..5) modules[8][k] = fmtBit(14 - k)
        modules[8][7] = fmtBit(8)
        modules[8][8] = fmtBit(7)
        modules[7][8] = fmtBit(6)
        for (k in 0..5) modules[5 - k][8] = fmtBit(5 - k)
        for (k in 0..7) modules[8][size - 1 - k] = fmtBit(k)
        for (k in 0..6) modules[size - 7 + k][8] = fmtBit(14 - k)
        return modules
    }
}

@Composable
fun QrCodeCard(
    payload: String,
    size: Dp = 180.dp,
) {
    val matrix = remember(payload) { QrEncoder.encode(payload) } ?: return
    Box(
        modifier =
            Modifier
                .clip(RoundedCornerShape(12.dp))
                .background(Color.White)
                .padding(10.dp),
    ) {
        Canvas(modifier = Modifier.size(size)) {
            val n = matrix.size
            val cell = this.size.width / n
            for (r in 0 until n) {
                for (c in 0 until n) {
                    if (matrix[r][c]) {
                        drawRect(
                            color = Color(0xFF060B14),
                            topLeft = Offset(c * cell, r * cell),
                            size = Size(cell + 0.5f, cell + 0.5f),
                        )
                    }
                }
            }
        }
    }
}
