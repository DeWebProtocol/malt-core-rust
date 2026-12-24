using F = Field<bls12_381::fq_config>;
using S = Field<bls12_381::fp_config>;
static constexpr F curve_b = F::from(4);
static constexpr F unused_gx = F::from(0);
static constexpr F unused_gy = F::from(0);
using Point = Projective<F, S, curve_b, unused_gx, unused_gy>;
