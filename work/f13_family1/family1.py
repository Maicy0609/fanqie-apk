"""f13 family1 (selector 1/4/7/10/13) pure-computation implementation.

Whirlpool-like custom variant: 512-bit state (8 x u64), 64-byte blocks,
10 rounds, eight 256 x u64 T tables per branch, Miyaguchi-Preneel style
feedforward with a per-branch message-word permutation.  See lift_notes.md
for the derivation and evidence labels.  No native code / oracle is used.

Message is qh (32B) || bm (16B) || ts (u32 little-endian), 52 bytes,
padded Whirlpool-style: 0x80, zero bytes to 32 mod 64, then the bit
length as a 256-bit big-endian integer.  Output is the 16-byte head
folded from the final state plus the shared 4-byte f13 tail.
"""
import base64
import struct

_MASK64 = (1 << 64) - 1

# Round-constant source table (.rodata VA 0x100a6768, file offset 0xa6768,
# little-endian u64 words; the 88-byte table repeats in .rodata).
_RC_SRC = (
    0x87aeea5dab37cd6b,
    0x7ff48becb4f54087,
    0xb0724c06706bbd5d,
    0x1fe5dfb1143e328d,
    0x1a2331d00af4f1f2,
    0xcaff7131bb1e71ba,
    0x33385e1042752218,
    0xff01ed65d4a441fb,
    0x0adb1ec8828c80e8,
    0x62475d12f4e06fe7,
    0x00bd0b238da4fe72,
)

# Per-branch parameters.
#   seed: stage-1 seed immediate (only its low 6 bits matter, via rotations)
#   perm: data[k] initially = state[k] ^ msg_word[perm[k]]
#   rel:  T_b[x] = rol64(T_0[(x & ~7) | rel[b][1][x & 7]], rel[b][0])
#   t0:   base64 of T_0 as 256 little-endian u64 words, dynamically
#         extracted from the native static-init tables (generated at
#         runtime from the A/B 16-byte tables at file offsets
#         0x666a0 / 0x66780; see lift_notes.md).
_BRANCHES = {
    1: {
        "seed": 0xefb07a12,
        "perm": (7, 2, 4, 6, 1, 5, 0, 3),
        "rel": ((0, (0, 1, 2, 3, 4, 5, 6, 7)), (47, (2, 0, 5, 3, 6, 1, 7, 4)), (30, (5, 2, 1, 3, 7, 0, 4, 6)), (13, (1, 5, 0, 3, 4, 2, 6, 7)), (60, (0, 1, 2, 3, 6, 5, 7, 4)), (43, (2, 0, 5, 3, 7, 1, 4, 6)), (26, (5, 2, 1, 3, 4, 0, 6, 7)), (9, (1, 5, 0, 3, 6, 2, 7, 4))),
        "t0": (
            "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"
        ),
    },
    4: {
        "seed": 0x9cca31f4,
        "perm": (2, 3, 1, 4, 5, 0, 7, 6),
        "rel": ((0, (0, 1, 2, 3, 4, 5, 6, 7)), (13, (1, 6, 4, 5, 7, 0, 3, 2)), (26, (6, 3, 7, 0, 2, 1, 5, 4)), (39, (3, 5, 2, 1, 4, 6, 0, 7)), (52, (5, 0, 4, 6, 7, 3, 1, 2)), (1, (0, 1, 7, 3, 2, 5, 6, 4)), (14, (1, 6, 2, 5, 4, 0, 3, 7)), (27, (6, 3, 4, 0, 7, 1, 5, 2))),
        "t0": (
            "1e8E4u1nLJh+dy7sktGvOtF+Oq8u7HeS7NGSdzqvfi53HDoJhUHWJ0F3J9Y6CRyFCUGFHCfWdzqh"
            "m9amF2t7iG+g1k0ULktyFGb3CgBq4WPMAwiaf2XG1mXM1sYImgN/QZq2jQiHl5PKVb3cxJn8/7cm"
            "iG5RDcezDbezx4huJlGdqD1NjFVHdJNLEYvri6AWR0XQqIuINKpjzAoil+2VI9fq/41R+07L+9fL"
            "Tv+N6lGN+1Hqy07X/06N/9dR6vvLpYekooo34L43pb7gpKKHiqI3ioe+4KWk4KKkpYqHN76za5Ic"
            "drQ1rxAWJbKlotgdohAd2CWyFqWyoqUWHdgQJSeS7xybbgtmbidmC+8ckpscbpuSZgsn7wsc7yeb"
            "km5mmW8qInuz3wSzmQTfKiJveyKze28E35kq3yIqmXtvswTCHCvVbAMK+gPC+gor1RxsOh/3cvFs"
            "rAxsOgys93If8bwNhZFvqyhcq7xcKIWRDW+Rq28NXCi8hSiRhbxvDatcRz67BrpHsWdHR2exuwY+"
            "ugZHuj5nsUe7sQa7R7o+R2dAhs1B07/eqb9Aqd7NQYbTQb/ThqneQM3eQc1A04a/qShjK7kRcQrZ"
            "cSjZCiu5YxG5cRFj2QooKwq5KygRY3HZ/zKxRvFO6vRO//TqsUYy8UZO8TL06v+x6kax//EyTvSm"
            "3qB5MFKW/FKm/Jaged4wSRsr9QmfOZmfSZk5K/UbCcyyyiXBYWotYcwtasolssElYcGyLWrMymol"
            "yszBsmEtrlfavCUujDwurjyM2rxXJbwuJVc8jK7ajLzariVXLjzgUH677OIPzuLgzg9+u1DsYW5Q"
            "imAqt1AW7f5t3Da0zhgQc/vR3O/x+aTfyiTHnH8GSx6xcZ1+mKSfBzeHiGCEyi9JarSea0vtMZq3"
            "ppvWEJvtENaatzGmRmIC7tryKgZAqsd65895Qc9AQXnHeqrnes/nqkF5QMd5esdA56rPQU09bMm3"
            "if0DiU0D/WzJPbfJibc9A/1NbP3JbE23PYkDtSgM/gJajr1atb2ODP4oAv5aAii9jrUMjv4MtQIo"
            "Wr2BDaYQ6LGn6bGB6aemEA3oELHoDemngaanEKaB6A2x6exdfZPi4Xms4eyseX2TXeKRu2zg9sxR"
            "88yR81Fs4Lv2Egl0BgA1jYAltAFlebfg7LUNtl2AaBJpaLVpErZdDYA4Xzim9MiPE0hQAeZQEzbm"
            "E0jmNgHmUFDmE1BQ5jZIAeMdHTzT3EyL3OOLTB08HdM83NMdi0zjHUw8HePTHdyLOvTcpkiPmAiP"
            "OgiY3Kb0SKaPSPQImDrcmKbcOkj0jwjPzJEHG/waBfzPBRqRB8wbB/wbzAUaz5EaB5HPG8z8BfMG"
            "Ji9kjWJbjfNbYiYvBmQvjWQGW2LzJmIvJvNkBo1bItcJuQlBetFBItF6CbnXCblBCdfReiIJerkJ"
            "IgnXQdFdLf9Gs3LJ5XJd5cn/Ri2zRnKzLeXJXf+IPC4ckfwI7Jr2Is4J4J464Jo6niLO9gnO4An2"
            "Op6aIp7OIpoJ9uA6Kv+H8VKAXZHkLBwGpSb26ybk6/YcBiylBialLOv25BzUtNP72nalPnbUPqXT"
            "+7Ta+3batD6l1NOl+9PU2rR2Pi+BkaPzH7C2OU2ZlmLHh37HOX6HmZZNYpbHYk1+hzmZiHoMPfq0"
            "47K0iLLjDD16+j20+nqy44gM4z0MiPp6tLJZDZ5awsm1C8lZC7WeWg3CWsnCDQu1WZ61Wp5Zwg3J"
            "C5ldRdbFR6bfR5nfpkXWXcXWR8Vd36aZRabWRZnFXUffJ+lk3eKV2IaVJ4bYZN3p4t2V4umG2Cdk"
            "DhgjgT2uDFmUjmYSmuceGOeUGB5mEo6aEueajhgelGYeEmaUmo7nGM0ElDiJpyfEZcANLA1lQV9l"
            "ZV9BDSzADSxlDcBfQWUNHUfdl8IDdkdlD8nsz3DdTHBlTN3J7A/P7HDPD0zdZcnhqI0BT2ck7Gfh"
            "7CSNAahPAWdPqOwk4Y37JmSFkkryNDxCPtcI9dnw9Tzw2T7XQgjX9QhC8Nk8PtnXPjwIQvXwDb/O"
            "ctiI9EqIDUr0znK/2HKI2L9K9A3O9HLODdi/iEpQ8Uerj8b89cZQ9fxHq/GPq8aP8fX8UEf8q0dQ"
            "j/HG9cs44UEroEsmoMsmS+FBOCtBoCs4JkvL4UtB4csrOKAmAKTg9/UEGp2g4Grv5O05Ve2gVTlq"
            "7+Dk7+3k4FU5oGrSG366KgFEmjn52+RVgj1hgjlhPdvk+VXkglX5YT0527yduFhKWvruWrzu+rhY"
            "nUqTcXI9yPoYWPqTWBhyPXHIr7fEG8VaQOhar+hAxBu3xRtaxbfoQK/EQBvEr8W3Wuie4dN3aE1s"
            "YE2eYGzTd+FojixV2LvQA2vQjmsDVdgsuwuBvaeoblaGbguGVr2ngainbqiBhlYLvVanvQuogW6G"
            "d+nfaXnACjaOiLvgjuQSKOSOKBK74IiO4OSOiCgSjrtZrhu7Bx908R9Z8XQbu64Hux8HrvF0WRt0"
            "uxtZB64f8bj5za4H8CQFXqO+I9LaCBho/L0eo/uz90l+UgEfu+q+hDmLrW6GJa9ilofBBYUr1YLM"
            "JF/e2uK+zKcMR4aH0Xyxo9bSzav5BtytPPBTk3XqILd4aUpEmPwJNNLTCn3RvRFPuEuGNpb2XWp+"
            "+RidApIQt8OPhaiA0xXMFxk/cACjhLy0GNvIm16P8M3QpZNXUOgHP/cbneSL+sQTmkjZ64k="
        ),
    },
    7: {
        "seed": 0xac5e15f7,
        "perm": (2, 7, 3, 4, 1, 5, 0, 6),
        "rel": ((0, (0, 1, 2, 3, 4, 5, 6, 7)), (10, (2, 0, 4, 6, 7, 1, 3, 5)), (20, (4, 2, 7, 3, 5, 0, 6, 1)), (30, (7, 4, 5, 6, 1, 2, 3, 0)), (40, (5, 7, 1, 3, 0, 4, 6, 2)), (50, (1, 5, 0, 6, 2, 7, 3, 4)), (60, (0, 1, 2, 3, 4, 5, 6, 7)), (6, (2, 0, 4, 6, 7, 1, 3, 5))),
        "t0": (
            "uv2AXL3shRPP7sWdUjr1R+46z/XFR51SOkfunc9S9cUw+JSMqLknMvi5MCeUMoyouTL4jDCoJ5Qy"
            "qLkn+JSMMLnIc0X4cJJKyHC5knNKRfhwSshFufiSc0r4cJLIc0W5GuPIdrxYEr5+CiDnj1BMcwpQ"
            "fkwgc+ePUHMK536PTCAYXa8a9xKQoxFhEsDR7zqEYe8ROhKEwNFHo/XyuWgd6pss0vnHNPG5cZuB"
            "BsApWtabKXFagdYGwCnWmwZxwFqB1mYYKFtTuwFmU9a7GAEoW5z0o29LCYFf9AmcgaNfb0t76uIY"
            "cKWan+qle5rinxhwpZ/qGHtwmuKfcKWa6uIYez5SQPB941dNUuM+V0BN8H3jTVLwPn1XQE1941dS"
            "QPA+0Lb3XC4mjYG2JtCN94FcLiaBtlzQLo33gS4mjbb3XNAh+sq6S94jGNsk65mBxplTGruM2aYu"
            "etb2U/kt3pYpmKQxk5uUEiA+MRKkIJM+m5QSPjGbpJQgkz6UEiAxk5ukLbFLf2Jl4quVjrRjjTIs"
            "eI4ylSy0eGONMniOY5WNLLRNYe5926g3eEcl+8CyqFwhJahHXPshwLKoISXAR7Jc+zF+k5oNqibC"
            "fqoxJpPCmg2qwn6aMQ0mk57di9y0KdHvgNftmRsgAavXIIAB7auZGyCr15mAGwHtqxsgAdftmYCq"
            "ipmxcUYjA4pGqiOZA7FxRgOKsapxI5kDcUYjipmxqqwvMXn0w1a3L8OsVjG3efTyAFaNXvQAvAD0"
            "8gBWvI1ekPmVuNyfd7g6M8ZGIsFMLhBLo/1sgmkTS4IQaaMT/WwTQgXrZQuH4kILE4cF4utlKSMO"
            "xQMuJPh92imYDgw3A2JHHWBBCRBXRwliEB1XYEEJV0dgYkEQHVdBCRBHHWBiWaVPQrlg3FzFvAUZ"
            "81lbSrxZxVsFShnzq0rqpUity/x90hxSa74GItK+fQYcIlJrviLSUn1rBhwia74G0hxSfUr1JiiL"
            "MET/9TBKRCb/KIu6ZkRZDKhHrGaoukdErFkM+GShuZdwsIBkcPiwoYC5l3CAZLn4l7ChgJdwsGSh"
            "ufgi41jBACWsYuMlIqxYYsEAJWLjwSIArFhiACWs41jBIu3M/7BHuPZPzLjt9v9PsEe4T8yw7Uf2"
            "/09HuPbM/7Dtq5rekA0uZN6aLqtk3t6QDS7empCrDWTe3g0uZJrekKur00aWzeWDydPlq4NGyZbN"
            "5cnTlqvNg0aPWyhmUI9FTmQ2b4BQOpCQNjpkkG+QgFAfPFRjQXI8NzxyHzxUN2NBGoRg2ct1KdmE"
            "dRopYNnZy3XZhNkayylg2ct1KYRg2Rr3OEwBlw3pnjgN9+lMngGXDZ44AfeX6Uyelw3pOEwB9xPo"
            "I4jzJVGr6CUTUSOriPMlq+iIE/NRI6vzJVHoI4gTLcyHjmUheSLMIS15hyKOZQKq36Ph4vfiquIC"
            "99/io+H/VY8j11dXMVVX/1ePMSPXVzFVI//XV49mWDEPZIBHf0qccrKp9mKAnPZKYnKAsqn2gJyy"
            "SqlicoCp9mKccrJKghC+TwUzdWIQM4J1vmJPBTNiEE+CBXW+MyaYhjXvp6E7q49Ond+8pavfO7yP"
            "pU6d36WrTjudvI+lnd+8q49OO7tVblTpn72ein0YXJHL28p9y4rbGMpckcvKfVyKkdsYlSaY7GA/"
            "wA0mP5XAmA3sYD8NJuyVYMCYDWA/wCaY7JWuA727qulD6APprkO96Luq6egDu66qQ73oqulDA727"
            "rjyIz2jaMT0MiDE8Pc8MaNoxDIhoPNo9zwzaMT2Iz2g8B5zZS6MKxKE2Sbosc0gIoElINgi6oCxz"
            "SKBJLDZzCLrorMSHY2YaJ6xm6BrEJ4djZiesh+hjGsQnY2YarMSH6LLjalZWZVqt42WyWmqtVlZl"
            "reNWslZaaq1WZVrjalay3/6760nJm27+yd+bu27rSclu/uvfSZu7bknJm/67698p3wRmKKTQqhbK"
            "1zvb4/2TyuMW/deTO9vjk8o7Ftv9168/ToaKY922P2Ov3U62hopjtj+Gr4rdTraKY90/ToavS8l6"
            "ILiKb33Jiktven0guIp9ySBLuG96fbiKb8l6IEt2iuIk4yo5JooqdjniJiTjKiaKJHbjOeIm4yo5"
            "iuIkdph4W1mXtlf6eLaYV1v6WZe2+nhZmJdXW4C3/SHyuX17ONFAakipyGLRqTjIQGJqSKli0Wo4"
            "SMhAYkipyNFAajgnM5Eddp2NTzOdJ42RTx12nU8zHSd2jZElPjTv4vslbwIeJO1E9zvMHvcCOyTM"
            "7UT3zB7tAkQ7JO22TkZlHDxCgBLYpXQSPgISEoA+2AKldBICEqWAdD7YAnQSPhLYpYBbB2L3nvPN"
            "VQfzW81iVfee81UH91uezWJVnvPNB2L3WwZqVWE+i/c5aosG91U5YT6LOWphBj73VTk+i/dqVWEG"
            "nouVz47kfLeL5J58lbfPjuS3i8+ejnyVUxCY6TxaQXr4QzmI1ULak0NC+No5k4jVF/JFFnNAFbf4"
            "EGlZZcTx/GcjahTtUIImqKcN1wsgimaq96OqhwB9/McnPk8vVBO1E2z9LyTE1qFDkABj7s3SCwvh"
            "kSvHP5JXA6B7Nwu9yd9+QAQpZFA9t2fETJW9kNHwxJBn0Uzwlb1C+8909pYWczoAXmb1q63hhMrV"
            "vGTz4jUOY+MzmcUp2ZuGN6E2m+kKHFkXZMJ/nvTKPF5mzc33SnaIMocUgiN0yljlYHCMXS0="
        ),
    },
    10: {
        "seed": 0xb3d768a8,
        "perm": (5, 6, 2, 0, 3, 1, 7, 4),
        "rel": ((0, (0, 1, 2, 3, 4, 5, 6, 7)), (25, (7, 1, 6, 0, 3, 4, 5, 2)), (50, (2, 1, 5, 7, 0, 3, 4, 6)), (11, (6, 1, 4, 2, 7, 0, 3, 5)), (36, (5, 1, 3, 6, 2, 7, 0, 4)), (61, (4, 1, 0, 5, 6, 2, 7, 3)), (22, (3, 1, 7, 4, 5, 6, 2, 0)), (47, (0, 1, 2, 3, 4, 5, 6, 7))),
        "t0": (
            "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"
        ),
    },
    13: {
        "seed": 0x946d9b66,
        "perm": (5, 3, 7, 4, 2, 0, 6, 1),
        "rel": ((0, (0, 1, 2, 3, 4, 5, 6, 7)), (27, (1, 3, 0, 5, 7, 4, 2, 6)), (54, (3, 5, 1, 4, 6, 7, 0, 2)), (17, (5, 4, 3, 7, 2, 6, 1, 0)), (44, (4, 7, 5, 6, 0, 2, 3, 1)), (7, (7, 6, 4, 2, 1, 0, 5, 3)), (34, (6, 2, 7, 0, 3, 1, 4, 5)), (61, (2, 0, 6, 1, 5, 3, 7, 4))),
        "t0": (
            "dfsBuHvZCyaf3Ys7pHTrjouf6910O46k64uOnzvdpHSXQJrn1elp2pqXaUDp59rVaZral+dA1ena"
            "adWaQJfp52dK4TRaRRQR4WcUSkU0EVp9ofiA7p8z3/h9M6GfgN/uc8RZ8dkcsAhZc7DEHPEI2bBZ"
            "CHPxxNkcCLDZWcRzHPGLszhXFdqbXV+f0fbuRgdo0V8Hn0b2aO6HDoYsMsYfn3itnZqKjS0Jk/4B"
            "n0uFlvJb1oLvZPjmAYJb5tb47wFkbNumkIETFuIo8y0Gt+R1wS0odfPkBsG3dS3BKAbzt+SSQmy+"
            "2F1wU2yScEJdvlPYcGxTkr5C2F1TcNhsQpJdvl92SnyUfEB4Sl9Adnx8eJRASnhffHaUfHhAlEp2"
            "X3x8KDV9/aQll/19KJc1Jf39pJd9/Sj9NaQl/ZekfTUoJf3RbEyjldqjmTRF4yai/OXj4zTlRfwm"
            "46Ll4+M0JkWi/LbaUHTL+PWkULb12vh0pMtiLVmeie9v3Vliby3vnt2JfStQtakIGzhQfRsrCLU4"
            "qQBoaACuAKG9aAChaAAAva4SceOfTVnjeqludw0Z5zASd6kwbucNEhmu/v3G0Dd7iD5Srae2o5+A"
            "rT6fUqOngLafrYA+p1K2o4Cftq1SPqOnAcmuphgZJ1yuASfJGaZcGCeuXAGmyRgZXCcYrskBGaZA"
            "ip9gzDHZ60arnyGuQUWNn0ZFq0Ehja5Fn41GIauuQXREXsAodQufXnQLRHXAnyjStdnfX2WGNNnS"
            "hrVl3zRfmgipNd6NPTypmj0IjTU83j2pPJo1CN6NYv323AMF00Em1jPAzSCe6M7QQtUlE6nrBrtp"
            "TzsHXvxpBl67B0/8O9O8oQ2MK9c4cpLxahjN9az8/t5F9Rg+6d78Pv4YRen1WQsEWDHvWxGOxjvH"
            "3oH6dzuO+saBx3fe+jt3jsfG3oHtrekwogUQW+ntEK0FMFuiEOlb7TCtogVbEKLpre0FMF7+EebV"
            "B3TWEV50/gfm1tV0EdZe5v7VB9Z01RH+XgfmRyvPE9dFpsvPR6YrRRPL16bPy0cTK9dFy6bXzytH"
            "RRMUc4kPHJwaC4kUGnOcDwscGokLFA9zHJwLGhyJcxScDx4ezWXHiPfVzR73Hohl1cf3zdUeZR7H"
            "iNX3x80eHohllATj+6ZRgi/jlIIEUfsvpoLjL5T7BKZRianj8M9D9zS50JI8Tm3NRpK5zdBtPEZO"
            "zZJGuTzQTm1GzU6S0LltPJBEK0S/C0C5K5BARAtEub9AK7mQRES/C7lAvytEkAtEGl1v0/9KlVFv"
            "GpVdStNR/5VvURrTXf9KUZX/b10aStOpmEjozygdfUipHZgo6H3PHUh9qeiYzyh9Hc9ImKko6H1m"
            "OxhCiUxsO31MZokYbEJMO2x9GGZCiWxMQjtmfYkYX0wNMdMiCs0NXwpMIjHN0woNzV8xTNMizQrT"
            "DUxfIjEtNdE5Beg2/+T8DzAADwDhD+QA/A8w4QAAD+HkMPwAD4I4vmUlH3FxvoJxOB9lcSU9s0BR"
            "RzLoEkA96LMyURJHUR0qc0sYGw4qURsdGHMOSxsqDlFzHUsYDhtLKh1RGHPXHfAknMX2MfDYF/n1"
            "2DGTF/Ax2Nj5k/UxF5Pw+dj12APo2YOzyBMJ2QMT6MiDCbMT2QkDg+izyAkTs9noA8iDn289Ps0q"
            "Szo9n0tvKj46za/BNa8+YM3LNa/NwWCvyz4n9F3vczb5Gl0n+fQ27xpz+V0aJ+/0czYa+XNd9Cc2"
            "7/eKMtvlJJg3MveYiiTbN+WYMjf324rlJDeY5TKK9yTba0aUu/UvUhKUa1JGL7sS9VKUEmu7RvUv"
            "ElL1lEZrL7tOYCWhP1gObiVODmBYoW4/DiVuTqFgP1huDj8lYE5YobHemVlQBlXtmbFV3gZZ7VBV"
            "me2xWd5QBu1VUJnesQZZxbesUd5H/lCsxf63R1FQ3v6sUMVRt95HUP7erLfFR1E/KWEdB1tHc2E/"
            "RylbHXMHR2FzPx0pB1tzRwdhKT9bHY8GtLnsyyR0tI8kBsu5dOwktHSPuQbsy3Qk7LQGj8u5CSGF"
            "kSeO5xqFCechjpEaJ+eFGgmRISeOGucnhSEJjpEWaqgPtm2/bKgWv2ptD2y2v6hsFg9qtm1sv7ao"
            "ahZtD5L74GWS+grc4JIK+/pl3JIK4NySZfuS+twKkuD7kvpl7IFCiaNTm3xC7JuBU4l8o/6e7uZp"
            "XTE2hJM+8utZngUqqgmzIH3Ytwkq2Kp9s7cg2Am3KrOqIH232CAJqip9swbwSypEX1NMbINy+dG7"
            "Wi7E0/LvrfZEZ4kdT/VpMuyW1ZRY+Ey8zY5Y1c2UvPiOTBHK6y5qbpC2zJ930OsnUUuIipXFWgVj"
            "HZWIY4oFxR1aY5UdiMWKWgUdY1qViogFxV5HgLui0FVXgF5VR9C7V6JVgFdeu0ei0FdVooBHXtC7"
            "7yvEoc0HuJXE77grB6GVzbjEle+hK80HlbjNxCvvB6Fl23hZlDZ7y8AeotAQxhYfosAWHsbQHxAW"
            "oh/A0B4QxhnJd60bCfuEUYYmQjIJ8PASC7WSGKOXJuxhJ8+/Yy7Btr+7mzwV9hBiqv4PzMLUT6k8"
            "b+1g3xiZsFFlD35yGb+RVQaflVM87Q23o4jYpEnhAIWRE+1p4V3AZe77GwrifKS6dv1t8Xeu4FYs"
            "bHMSypWPaBLyW42V9j7j5npHZ3kzRGKrrBIbnI5+rfW4gTvnUvLhoVtTVtWPplNALO6fGrw="
        ),
    },
}


def _ror64(x, r):
    r &= 63
    return ((x >> r) | (x << ((64 - r) & 63))) & _MASK64 if r else x & _MASK64


def _rol64(x, r):
    r &= 63
    return ((x << r) | (x >> ((64 - r) & 63))) & _MASK64 if r else x & _MASK64


_TABLES = {}


def _tables(sel):
    """Return the branch's eight T tables, deriving T_1..T_7 from T_0."""
    if sel not in _TABLES:
        br = _BRANCHES[sel]
        t0 = struct.unpack('<256Q', base64.b64decode(br['t0']))
        tabs = []
        for total, p in br['rel']:
            tabs.append(tuple(
                _rol64(t0[(x & ~7) | p[x & 7]], total) for x in range(256)))
        _TABLES[sel] = tuple(tabs)
    return _TABLES[sel]


def _rho(a, tabs):
    """Whirlpool rho: out[i] = XOR_j T_j[byte_j(a[(i-j) mod 8])],
    byte_j being the big-endian byte at position j."""
    out = []
    for i in range(8):
        v = 0
        for j in range(8):
            v ^= tabs[j][(a[(i - j) & 7] >> (56 - 8 * j)) & 0xff]
        out.append(v)
    return out


def _compress(state, block, tabs, rc, perm):
    """One 64-byte block compression.

    key[k]  = state[k]
    data[k] = state[k] ^ msg_word[perm[k]]     (msg words big-endian)
    rounds r = 1..10:
        key  = rho(key);  key[4] ^= rc[r]
        data = rho(data); data[k] ^= key[k]
    feedforward, for k = 0..7 with i = (k + 4) mod 8:
        new_state[i] = data[k] ^ msg_word[(k + 5) mod 8] ^ state[i]
    """
    m = struct.unpack('>8Q', block)
    key = list(state)
    data = [state[k] ^ m[perm[k]] for k in range(8)]
    for r in range(1, 11):
        key = _rho(key, tabs)
        key[4] ^= rc[r]
        data = _rho(data, tabs)
        data = [data[k] ^ key[k] for k in range(8)]
    new = [0] * 8
    for k in range(8):
        i = (k + 4) & 7
        new[i] = data[k] ^ m[(k + 5) & 7] ^ state[i]
    return new


def _tail(head):
    """Shared f13 4-byte tail, a function of head[:8] only."""
    mask = 0xffffffff
    h = 0x20220420
    for i, cb in enumerate(head[:8]):
        if i & 1 == 0:
            h = (((h << 7) & mask) ^ cb ^ (h >> 3) ^ h) & mask
        else:
            h = (~((((h << 11) & mask) | cb) ^ (h >> 5) ^ h)) & mask
    out = bytearray(struct.pack('<I', h))
    out[0] &= 0xdb
    out[3] ^= 1
    return bytes(out)


def family1(sel, ts, qh, bm):
    """Compute the 20-byte f13 value for a family1 selector.

    sel: one of 1, 4, 7, 10, 13
    ts:  timestamp (u32)
    qh:  32-byte query hash
    bm:  16-byte body hash
    """
    if sel not in _BRANCHES:
        raise ValueError(f'not a family1 selector: {sel!r}')
    if len(qh) != 32 or len(bm) != 16:
        raise ValueError('qh must be 32 bytes and bm 16 bytes')
    br = _BRANCHES[sel]
    seed = br['seed']
    ts &= 0xffffffff
    # Stage 1: round constants, source table rotated by (seed + ts) & 63.
    # rc[0] is generated but unused; rounds use rc[1]..rc[10].
    rc = [_ror64(w, seed + ts) for w in _RC_SRC]
    # Stage 2: every state word starts as ts rotated by (seed - 1 + ts) & 63.
    iv = _ror64(ts, seed - 1 + ts)
    state = [iv] * 8
    # Message packing and Whirlpool-style padding.
    msg = bytes(qh) + bytes(bm) + struct.pack('<I', ts)
    pad = bytearray(msg)
    pad.append(0x80)
    while len(pad) % 64 != 32:
        pad.append(0)
    pad += (len(msg) * 8).to_bytes(32, 'big')
    tabs = _tables(sel)
    for off in range(0, len(pad), 64):
        state = _compress(state, bytes(pad[off:off + 64]), tabs, rc, br['perm'])
    # Output folding: bytes [1,3,5,6] (little-endian byte indices) of the
    # state words, words 3,2,1,0 XOR words 7,6,5,4.
    a = b''.join(bytes((state[w] >> (8 * b)) & 0xff for b in (1, 3, 5, 6))
                 for w in (3, 2, 1, 0))
    b = b''.join(bytes((state[w] >> (8 * b)) & 0xff for b in (1, 3, 5, 6))
                 for w in (7, 6, 5, 4))
    head = bytes(x ^ y for x, y in zip(a, b))
    return head + _tail(head)


if __name__ == '__main__':
    _qh = bytes.fromhex(
        'b99a120f18a8f75dbe890080071f8808d1c6ac3123393f4fced7ea1c6df59b11')
    _samples = [
        (1, 1700000002, '3449c28e7245f9fb12c1c4c6a118bd5dd8b1f0de'),
        (4, 1700000012, '59e1480c94544f54edc856916a6e2a875abcd8b1'),
        (7, 1700000013, '6be6038bb5b432b357d080c32d1e733c0023500b'),
        (10, 1700000030, '173b9c8f1071de88379d8e015d310f01493eb852'),
        (13, 1700000010, '51ecde3d0c48dabd1dfc9eca3798b79bd322bdb0'),
    ]
    for _sel, _ts, _exp in _samples:
        _got = family1(_sel, _ts, _qh, bytes(16)).hex()
        print(_sel, _got, 'match', _got == _exp)

