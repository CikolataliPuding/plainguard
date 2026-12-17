type Props = { user: { name: string; bio: string } };

export function Profile({ user }: Props) {
  return (
    <section>
      <h1>{user.name}</h1>
      <div dangerouslySetInnerHTML={{ __html: user.bio }} />
    </section>
  );
}
