(function(){
  // Copy buttons
  document.querySelectorAll('.copy').forEach(function(b){b.addEventListener('click',function(){
    var t=b.parentElement.querySelector('pre').innerText;
    var p=navigator.clipboard?navigator.clipboard.writeText(t):Promise.reject();
    p.then(function(){b.textContent='Copied'},function(){b.textContent='Select text'});
    setTimeout(function(){b.textContent='Copy'},1400);});});

  // Tabs that switch panes
  document.querySelectorAll('.tabs[data-panes]').forEach(function(g){
    var tabs=g.querySelectorAll('[role=tab]');
    tabs.forEach(function(t){t.addEventListener('click',function(){
      tabs.forEach(function(x){var on=x===t;x.setAttribute('aria-selected',on);document.getElementById(x.getAttribute('aria-controls')).hidden=!on;});});});});

  // Benchmark inspector (values are the committed medians in bench/results-win11-i7-13650HX.txt)
  var DATA=[
    {name:'200 files',      node:126.5,  rust:30.2,  x:'4.2'},
    {name:'20,000 files',   node:762.0,  rust:81.9,  x:'9.3'},
    {name:'200,000 files',  node:4805.7, rust:387.8, x:'12.4'},
    {name:'This repo',      node:91.3,   rust:18.6,  x:'4.9'}];
  document.querySelectorAll('.bench').forEach(function(root){
    var tabs=root.querySelectorAll('[role=tab]');
    function set(i){
      var d=DATA[i];
      tabs.forEach(function(t,k){t.setAttribute('aria-selected',k===i)});
      root.querySelector('[data-r=rust]').innerHTML=d.rust.toFixed(1)+'<small>ms</small>';
      root.querySelector('[data-r=node]').innerHTML=d.node.toFixed(1)+'<small>ms</small>';
      root.querySelector('.fill.rs').style.width=(d.rust/d.node*100)+'%';
      root.querySelector('.fill.js').style.width='100%';
      root.querySelector('[data-r=axis]').textContent=d.node.toFixed(1)+' ms';
      root.querySelector('[data-r=x]').textContent=d.x+'\u00d7';
      root.querySelector('[data-r=cap]').textContent=d.name+' \u00b7 median of 30 runs';
    }
    tabs.forEach(function(t,i){t.addEventListener('click',function(){set(i)})});
    set(DATA.length-2);
  });

  // Paper: highlight current section in the index
  var toc=document.querySelectorAll('.toc a');
  if(toc.length&&'IntersectionObserver' in window){
    var map={};toc.forEach(function(a){map[a.getAttribute('href').slice(1)]=a});
    var io=new IntersectionObserver(function(es){es.forEach(function(e){
      if(e.isIntersecting){toc.forEach(function(a){a.classList.remove('on')});var a=map[e.target.id];if(a)a.classList.add('on');}});},
      {rootMargin:'-20% 0px -70% 0px'});
    Object.keys(map).forEach(function(id){var el=document.getElementById(id);if(el)io.observe(el)});
  }
})();
