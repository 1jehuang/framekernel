# Sourced by run-qemu.sh. QEMU_EXTRA_ARGS is a whitespace-split argument list.
select_qemu_cpu_args() {
  local have_kvm=$1 explicit_cpu=0 explicit_accel=0
  shift
  CPU_ARGS=(); effective_accel=tcg
  while (($#)); do
    case $1 in
      -cpu) explicit_cpu=1; shift; [[ $# -gt 0 ]] || return 2 ;;
      -accel) shift; [[ $# -gt 0 ]] || return 2; effective_accel=${1%%,*}; explicit_accel=1 ;;
      -enable-kvm) effective_accel=kvm; explicit_accel=1 ;;
    esac
    shift
  done
  if [[ $explicit_accel == 0 && ${QEMU_KVM:-1} != 0 && $have_kvm == 1 ]]; then
    CPU_ARGS+=(-accel kvm); effective_accel=kvm
  fi
  if [[ $explicit_cpu == 0 ]]; then
    if [[ -n ${QEMU_CPU:-} ]]; then CPU_ARGS+=(-cpu "$QEMU_CPU")
    elif [[ $effective_accel == kvm ]]; then CPU_ARGS+=(-cpu host)
    else CPU_ARGS+=(-cpu qemu64,+rdrand); fi
  fi
}
