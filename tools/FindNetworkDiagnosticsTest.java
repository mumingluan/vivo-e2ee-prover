package com.axuan.vivoe2eeprover;

public final class FindNetworkDiagnosticsTest {
 public static void main(String[] args) {
  check(Integer.valueOf(-10002).equals(FindNetworkDiagnostics.resultCode("FindPhone4.FindNetWork|FlowOpenFindNetWorkRole","open call back:-10002")));
  check(Integer.valueOf(0).equals(FindNetworkDiagnostics.resultCode("IFindNetWorkSwitch","open call back:0")));
  for(String text:new String[]{"open call back:1 token=secret","request id:123","open call back:1234567890123456","open call back:2147483648","open call back:"})
   check(FindNetworkDiagnostics.resultCode("FindNetWork",text)==null);
  check(FindNetworkDiagnostics.resultCode("OtherApp","open call back:1")==null);
  check(FindNetworkDiagnostics.resultCode(null,"open call back:1")==null);
  check(FindNetworkDiagnostics.resultCode("FindNetWork",null)==null);
  System.out.println("PASS numeric callbacks, unrelated logs, sensitive suffixes and overflow rejection");
 }
 private static void check(boolean ok){if(!ok)throw new AssertionError();}
}
