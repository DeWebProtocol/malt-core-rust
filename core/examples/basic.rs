use malt_core::{
    query::{execute, Request},
    tree::State,
    wire,
    writer::Writer,
    Cid, Descriptor, Profile, Result,
};

fn main() -> Result<()> {
    let target = Cid::raw(b"A locally verifiable report.");
    let mut state = State::new(Descriptor::map(Profile::Ipa256));
    state.insert(b"report.txt", target.clone());
    let writer = Writer::build(state)?;

    // The client selects the root and original label before receiving evidence.
    let request = Request::binding(writer.root(), b"report.txt");
    let response = execute(&request, writer.nodes())?;
    let data = wire::encode(&request, &response)?;
    let answer = wire::verify(&request, &data[..])?;
    assert_eq!(answer.binding, Some(target));
    println!("{}", writer.root());
    Ok(())
}
