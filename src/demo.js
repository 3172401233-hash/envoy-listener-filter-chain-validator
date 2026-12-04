import { evaluateAll } from './engine.js';
import {
  buildCorrectListener,
  buildBrokenOrderListener,
  buildConnections,
  buildListenerWithoutFallback,
  buildListenerMissingFilters
} from './fixtures.js';

function printResult(result) {
  const chain = result.matchedChain.name
    ? `${result.matchedChain.name} (${result.matchedChain.via})`
    : `未命中 (${result.matchedChain.via})`;

  console.log(`\n== ${result.connectionId} ==`);
  console.log(`  transport     : ${result.state.transportProtocol}`);
  console.log(`  命中 chain    : ${chain}`);
  console.log(`  解析协议      : ${result.protocol}（期望 ${result.intendedProtocol}）`);
  console.log(`  错误协议      : ${result.wrongProtocol ? '是' : '否'}`);

  if (result.duplicateMetadata.length) {
    console.log(
      `  重复 metadata : ${result.duplicateMetadata
        .map((item) => item.key)
        .join(', ')}（首次写入保留）`
    );
  }
  if (result.duplicateEvents.length) {
    console.log(
      `  重复事件      : ${result.duplicateEvents
        .map((item) => item.type)
        .join(', ')}（仅消费首次）`
    );
  }
  if (result.recoveryOrder.length) {
    console.log('  恢复顺序      :');
    for (const item of result.recoveryOrder) {
      console.log(`    - ${item.step} -> ${item.fallback}`);
    }
  }
  if (result.shortCircuit) {
    console.log(
      `  短路路径      : ${result.shortCircuit.phase} @ ${result.shortCircuit.at}`
    );
    console.log(`    路径步骤     : ${result.shortCircuit.path.join(' -> ')}`);
    console.log(`    错误         : ${result.shortCircuit.error.code}`);
  }
}

function run(label, listener, connections) {
  console.log(`\n########## ${label} ##########`);
  console.log(
    'listener filter 顺序:',
    listener.listenerFilters.map((filter) => filter.type).join(' -> ')
  );
  const results = evaluateAll(listener, connections);
  results.forEach(printResult);
}

const connections = buildConnections();

run('正确顺序（proxy_protocol -> tls_inspector -> original_dst）', buildCorrectListener(), connections);
run('错误顺序（tls_inspector 在 proxy_protocol 之前）', buildBrokenOrderListener(), connections);

const noFallback = evaluateAll(
  buildListenerWithoutFallback(),
  connections.filter((item) => item.id === 'conn-no-fallback-match')
);
console.log('\n########## 无 fallback chain ##########');
noFallback.forEach(printResult);

const { validateListener } = await import('./validator.js');
const missingCheck = validateListener(buildListenerMissingFilters());
console.log('\n########## 缺失/未知 filter 的静态校验 ##########');
for (const error of missingCheck.errors) {
  console.log(`- ${error.code}: ${error.message}`);
}
